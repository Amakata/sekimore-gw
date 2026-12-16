<!-- reviewed-up-to: 0.3.6 -->
# Upgrading: the changes each release requires

*[日本語版](UPGRADING.ja.md)*

**This guide lists only the releases that require you to change a file you own.**
For any release that is not listed, `sgw update --apply` is the whole upgrade (before 0.2.52,
`mise run upgrade:apply`; before base 0.2.20, raise the image tag and run `mise run gw:recreate`).
For what changed in each release, see the [changelog](CHANGELOG.md).

**Moving from 0.2 to 0.3:** read [From 0.2 to 0.3](#from-02-to-03) first.

**Staying on 0.2 with an `sgw` older than 0.2.87:** take 0.2.88 by name first,
`sgw self-update --version 0.2.88`, then `sgw update --apply`. Since 0.3.0 is out, a plain
`sgw update --apply` on such an `sgw` replaces it with the 0.3.0 `sgw`, which writes nothing in a
0.2 project and says so ([0.2.87](#0287-sgw-update-stays-on-the-projects-line)).

"A file you own" is a file that you copied from the sample:

| File | Owner |
|---|---|
| `.devcontainer/config/config.yml` | You. It contains the relay's configuration. From 0.2.60, `sgw update` never writes it. |
| `.devcontainer/config/config.sample.yml` | **Not you** from 0.2.60: every key there is, kept current by `sgw update`, for you to diff yours against. |
| `mise.toml` | You. It includes the host-side tasks and contains your own tasks. |
| `.devcontainer/docker-compose.yml` | You until 0.3.2-beta.7 (`sgw update --apply` rewrote the tags and nothing else). **Not you** from 0.3.2-beta.7: sgw rewrites it, and your compose settings go in `compose.local.yml`. |
| `.devcontainer/compose.local.yml`, `Dockerfile.local`, `devcontainer.local.json`, `scripts/post-create.local.sh` | You, from 0.3.2-beta.7: sgw writes `compose.local.yml` once and never the others ([0.3.2-beta.7](#032-beta7-sgws-files-and-your-own-files-are-apart-prerelease)). |
| `.devcontainer/sgw/` | **Not you** from base 0.2.20: `upgrade:apply` replaces it. Before base 0.2.20, you owned `.devcontainer/scripts/sgw.sh`. |

## Where to start reading

| Your current gateway | Read from |
|---|---|
| 0.0.x | [0.1.0](#010-the-relay-arrived) onward. If you do not want the relay, **you do not need to do anything**. |
| 0.1.0 – 0.1.8 | [0.1.9](#019-permissions-moved) onward |
| 0.1.9 – 0.2.6 | [0.2.7](#027-declare-your-projects-boards-breaking) onward |
| 0.2.7 – 0.2.14 | [0.2.15](#0215-a-secret-store-appeared) onward |
| 0.2.15 – 0.2.18 | [0.2.19](#0219-unlocking-became-required) |
| 0.2.19 – 0.2.21 | [0.2.22](#0222-the-proxy-credential-moved-into-the-store), **only if your upstream proxy requires a password** |
| 0.2.22 – 0.2.26 | [0.2.27](#0227-tags-have-to-be-signed), **only if the agent pushes tags** |
| 0.2.27 | [0.2.28](#0228-dependabot-alerts-are-optional), **only if you want the agent to read Dependabot alerts** |
| 0.2.28 | [0.2.29](#0229-unattended-unlock-is-available), **only if you want unattended unlock or want AI commits to remain Verified** |
| 0.2.29 – 0.2.36 | [0.2.37](#0237-the-gateway-needs-pid-host), **everyone** |
| 0.2.37 – 0.2.43 | [0.2.44](#0244-a-proxyjump-bastions-host-key-has-to-be-known), **only if an upstream uses a `ProxyJump` bastion** |
| 0.2.44 | [0.2.45](#0245-gwlogin-asks-on-a-terminal-and-stops-without-a-host-key), **only if an upstream needs a host key the gateway has not saved** |
| 0.2.45 – 0.2.50 | [0.2.51](#0251-poststartcommand-is-one-line-sgw-post-start), **everyone, one line in devcontainer.json** |
| 0.2.51 | [0.2.52](#0252-the-mise-layer-is-gone-sgw-update---apply-removes-it), **everyone: `sgw update --apply`, then commit** |
| 0.2.52 – 0.2.54 | [0.2.55](#0255-a-push-that-does-not-fast-forward-is-refused), **only if the agent rewrites branches it pushed** |
| 0.2.55 – 0.2.57 | [0.2.58](#0258-the-post-createsh-guard-lets-the-signing-key-through), **only if you edited `post-create.sh`** |
| 0.2.58 – 0.2.59 | [0.2.60](#0260-configyml-is-yours-and-configsampleyml-is-the-template), **everyone: a new file appears, commit it** |
| 0.2.60 – 0.2.63 | [0.2.64](#0264-the-configuration-listing-moved-from-sgw-check-to-sgw-config), **only if a script reads `sgw check`'s output** |
| 0.2.64 – 0.2.65 | [0.2.66](#0266-sgw-check-exits-1-on-a-missing-value), **only if a script runs `sgw check`** |
| 0.2.66 – 0.2.68 | [0.2.69](#0269-the-hosts-credentials-stay-out-of-dev), **only if you edited `devcontainer.json` or `post-create.sh`** |
| 0.2.69 – 0.2.70 | [0.2.71](#0271-claude-code-codex-and-the-skills-come-from-your-image), **everyone: check the Dockerfile has `sgw-install-ai`, then Rebuild Container** |
| 0.2.71 – 0.2.83 | [0.2.84](#0284-the-squid-template-is-read-from-where-the-template-mounts-it), **only if you have your own Squid template** |
| 0.2.84 | [0.2.85](#0285-pr-merge-checks-the-pull-requests-base-and-head), **only if the agent merges pull requests** |
| 0.2.85 – 0.2.86 | [0.2.87](#0287-sgw-update-stays-on-the-projects-line), **everyone: take 0.2.88 by name (`sgw self-update --version 0.2.88`), so that `sgw update` keeps the project on 0.2** |
| 0.2.87 | [0.2.88](#0288-sgw-moves-between-lines-safely), **only if you will move to 0.3: take 0.2.88 first** |
| 0.2.x, moving to 0.3.0 | [From 0.2 to 0.3](#from-02-to-03), **everyone**: the steps (`sgw update --apply --to 0.3` from 0.2.88), the exceptions to "0.2 keeps working", and how to go back. Then the 0.3.0-alpha.1 to 0.3.0-beta.2 sections, which the move lists |
| 0.2.86 | [0.3.0-alpha.1](#030-alpha1-the-github-api-can-run-in-a-sidecar-prerelease), **only if you edited `docker-compose.relay.yml`, or want the github sidecar** |
| 0.3.0-alpha.1 | [0.3.0-alpha.2](#030-alpha2-languages-live-in-optmise-prerelease), **only if your Dockerfile installs languages or writes under `/usr/local/share`** |
| 0.3.0-alpha.2 | [0.3.0-alpha.3](#030-alpha3-sidecar-text-is-checked-and-recreate-starts-sidecars-prerelease), **only if you run a command sidecar or a GitHub Enterprise Server whose Actions storage is on a private address** |
| 0.3.0-alpha.3 | [0.3.0-alpha.4](#030-alpha4-the-web-ui-moves-into-sekimore-relay-serve-and-the-sidecar-template-is-go-prerelease), **only if you use the Web UI's `/docs` or `/openapi.json`, or rely on the Web UI's access log** |
| 0.3.0-alpha.4 | [0.3.0-alpha.5](#030-alpha5-the-base-image-is-also-on-debian-13-prerelease), **only if you want Debian 13 in the dev container, or a script reads `python -m src.maint`'s `--help` or refusal text** |
| 0.3.0-alpha.5 | [0.3.0-alpha.6](#030-alpha6-the-gateway-image-is-smaller-and-a-reload-applies-more-prerelease), **only if you ran `git`, `uv`, `pip`, `dig` or `nslookup` by hand in `sgw shell`, or relied on a reload not applying `proxy.direct_egress` or `proxy.no_proxy`** |
| 0.3.0-alpha.6 | [0.3.0-alpha.7](#030-alpha7-the-rust-core-is-the-default-prerelease), **everyone on the prerelease: check the points listed there after the upgrade; and if you have your own Squid template, it must not contain `http_access allow allowed_destinations`** |
| 0.3.0-alpha.7 | [0.3.0-alpha.8](#030-alpha8-the-gateway-has-no-python-prerelease), **everyone on the prerelease: update `sgw` first; remove `SEKIMORE_CORE=python` if you set it; and if the agent merges pull requests, see From 0.2.84 / 0.2.85 there** |
| 0.3.0-alpha.8 | [0.3.0-alpha.9](#030-alpha9-a-range-over-1024-addresses-is-refused-prerelease), **only if `allow_ips` or `block_ips` has a range (`a-b`) of more than 1,024 addresses** |
| 0.3.0-alpha.9 – 0.3.0-beta.1 | [0.3.0-beta.2](#030-beta2-the-templates-dockerfile-keeps-the-languages-of-02-prerelease), **only if your Dockerfile came from a 0.3 template (moved with `sgw update --apply`, or made by `sgw init`): `sgw update --apply` brings back what it lost** |
| 0.3.0-beta.2 | Nothing: 0.3.0 is 0.3.0-beta.2 with its final version number. `sgw update --apply` |
| 0.3.0 – 0.3.2-beta.6 | [0.3.2-beta.7](#032-beta7-sgws-files-and-your-own-files-are-apart-prerelease), **everyone (the Web UI port, commit signing); the files of sgw's you edited only if you did (most projects edited the Dockerfile or devcontainer.json)** |
| 0.3.2-beta.7 | [0.3.2-beta.8](#032-beta8-the-approvals-key-moves-to-the-macos-keychain-prerelease), **only on macOS: approve once more** |
| 0.3.2-beta.8 | [0.3.2-beta.9](#032-beta9-configyml-is-a-request-and-sgw-lives-outside-the-home-prerelease), **everyone: reinstall `sgw` outside the home, approve `config.yml` once with `sgw restart`; Jira users: `read_fields`** |
| 0.3.2-beta.9 | [0.3.2-beta.10](#032-beta10-sgw-reserves-the-project-name-and-volumes-can-be-adopted-prerelease), **everyone: reinstall `sgw`, update, Rebuild; a project renamed in the past: `sgw volumes adopt`** |
| 0.3.2-beta.10 | [0.3.2-beta.11](#032-beta11-sgw-runs-the-plugins-from-its-own-compose-file-prerelease), **everyone: reinstall `sgw`, update, Rebuild, narrow Docker Desktop File sharing; a project that runs Jira / Confluence / Redmine by a hand-written service: `sgw plugin install`** |
| 0.3.2-beta.11 | [0.3.2-beta.12](#032-beta12-the-host-record-carries-a-count-and-plugins-carry-their-own-rules-prerelease), **everyone: reinstall `sgw`, update, Rebuild; a first start refused for an unrecorded name: `sgw init --reuse-volumes`** |
| 0.3.2-beta.12 | [0.3.2-beta.13](#032-beta13-lists-page-to-the-end-and-sub-issues-prerelease), **everyone: reinstall `sgw`, update, Rebuild; new CLI flags need the beta.13 gateway** |
| 0.3.2-beta.13 | [0.3.2-beta.14](#032-beta14-an-unknown-action-in-a-project-wide-sidecar-key-is-refused-prerelease), **only if `relay.project.permissions` names a sidecar action that does not exist: run `sgw check` first** |
| 0.3.2-beta.14 – 0.3.2-beta.17 | Nothing: `sgw update --apply` (they are in the 0.3.2 section below) |
| 0.3.2-beta.18 | Nothing: 0.3.2 is 0.3.2-beta.18 with its final version number. `sgw update --apply` |
| 0.3.2 – 0.3.4 | [0.3.5](#035-the-first-start-on-a-new-host-runs-the-approved-configuration), **only if a script runs `sgw update --apply` without a terminal**; otherwise nothing: `sgw update --apply`. Then the row below |
| 0.3.5 | [0.3.6](#036-redmine-time-permissions-basic-auth-options-and-the-plugin-question), **only to use the new Redmine permissions or options, or if a script runs `sgw update --apply` without a terminal**; otherwise nothing: `sgw update --apply` |
| 0.3.1, or 0.2.x moving to 0.3.2 or later | [0.3.2](#032-from-031-or-02x), **everyone: `sgw update --migrate`, then `--migrate --apply` (`--take-mine` when asked), then `sgw update --apply --force`, then Rebuild Container** |

Independently of the gateway version, a project created before base 0.2.20 must move to
`.devcontainer/sgw/` once, by hand. See
[base 0.2.20](#base-0220-devcontainersgw-and-mise-run-upgrade). After that move,
`mise run upgrade` lists each section of this guide that an upgrade crosses (`sgw update --notes`
from 0.2.47).

## From 0.2 to 0.3

0.3.0 is the 0.2-compatible version, with the gateway written in Rust. **What it promises:** a 0.2
project's `config.yml` keeps working, and so do the `sgw` and `sgw-agent` (`sekimore`) commands
0.2 had. The exceptions are [listed below](#what-does-not-carry-over-from-02); each is detailed in
its 0.3.0-alpha section.

**Command sidecars are experimental in 0.3.x.** A command sidecar (`relay.sidecars.<name>` other
than `github`) is new in 0.3. The permission names it declares may change (Issue #412). Since 0.3.2
the wire format is versioned: a sidecar of a version the gateway does not speak is refused, and one
from before versions (0.3.0, 0.3.1) still works. A sidecar built outside this repository is not
supported until Issue #412 is settled. See [docs/sidecar-protocol.md](docs/sidecar-protocol.md).

### Before you start

- Bring the project to the newest 0.2 first (`sgw update --apply` on the 0.2 `sgw`), and do what
  the 0.2 sections above ask. From 0.2.87, `sgw update` stays on 0.2 and only offers 0.3
  (`A newer line is out: 0.3 (newest 0.3.1) …`). An `sgw` older than 0.2.87 would replace itself
  with the 0.3.0 `sgw` instead: take 0.2.88 by name first, `sgw self-update --version 0.2.88`
  (an `sgw` older than 0.2.56 has no `self-update`: run install.sh with `--version 0.2.88`).
- Commit, and work on a branch: going back is then `git switch` (below).
- Export the secret store, a copy outside the gateway's volume: `sgw store export > store.json`.
  It is sealed, with the passphrase as its only protection: keep it out of the repository.
- Read [the exceptions](#what-does-not-carry-over-from-02). Two stop the gateway from starting:
  an `allow_ips` / `block_ips` range over 1,024 addresses, and `SEKIMORE_CORE` set to anything but
  `rust`.

### The move, in order

1. **Install the 0.3 `sgw`.** Every 0.2 `sgw` is older than 0.3.0-alpha.5, and its log and reload
   commands fail against a 0.3 gateway, so `sgw` moves first.
   - **An `sgw` of 0.2.87 or later** (0.2.88, after [Before you start](#before-you-start))
     installs it in step 3, as part of `sgw update --apply --to 0.3`, and runs again as it; until
     then the 0.2 `sgw` stays.
   - **An older 0.2 `sgw`** does not know `--to`: install the 0.3 `sgw` by name first, then go on
     with step 2.
     ```sh
     sgw self-update --version 0.3.1
     sgw --version
     ```
     `sgw self-update` replaces the `sgw` that runs (0.2.56 and later). The release's `install.sh`
     installs it, into `/usr/local/bin` with sudo from 0.3.2-beta.9 (`~/.local/bin` before):
     `curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.1/install.sh | sh -s -- --version 0.3.1`.
2. **`sgw update --to 0.3`**: the preview. Nothing is written. A 0.3 `sgw` shows what moves:
   the gateway and base pins, the template's files, and the UPGRADING sections crossed, this one
   first. A 0.2 `sgw` shows the pins only, since the 0.3 template comes with the 0.3 `sgw` (from
   0.2.88 it says so and links to this guide; 0.2.87 shows the pins and nothing more). Either way,
   read [What does not carry over](#what-does-not-carry-over-from-02) before step 3. Without `--to`,
   a 0.3 `sgw` in a 0.2 project writes nothing and says so.
3. **`sgw update --apply --to 0.3`**: a 0.2 `sgw` installs the 0.3 `sgw` and runs again as
   it; the 0.3 `sgw` rewrites the pins and the template's files, listing the files and the
   UPGRADING sections as it goes (from 0.3.0-beta.2, this section first). From 0.3.2-beta.7 the
   template's files are sgw's and rewritten: a file you edited stops it before anything is written,
   naming where your change goes ([0.3.2-beta.7](#032-beta7-sgws-files-and-your-own-files-are-apart-prerelease)).
   Move your changes, then run it again with `--force`. On a terminal it asks at the end
   `Recreate the gateway on … now? [y/N]`: `y` does steps 4 and 5; `N` leaves them to you. Without
   a terminal (`--no-tty`, a pipe) it does not ask: the recreate, the unlock and the Rebuild are
   listed under "What is left", and it exits 0.

   To see what you changed in a file, diff it against the template of the version you moved from
   (here 0.2.88):
   ```sh
   curl -fsSL -o /tmp/Dockerfile.0.2.88 \
     https://raw.githubusercontent.com/Amakata/sekimore-gw/v0.2.88/relay/templates/devcontainer/.devcontainer/Dockerfile
   diff /tmp/Dockerfile.0.2.88 .devcontainer/Dockerfile
   ```

   The UPGRADING sections the move crossed, whole: `sgw update --notes --since 0.2.88` (the version
   you moved from; an `sgw` of 0.3.0-beta.2 or later). A plain `sgw update --notes` after the move
   prints nothing: the pins are already the new version.
4. **`sgw recreate`**: the gateway on the new version.
5. **`sgw unlock`**: the secret store, if the recreate did not open it.
6. **Rebuild Container** (VS Code command palette): the dev container on the new base. Steps 4 and
   6 are both needed; Rebuild Container alone leaves the old gateway running.
7. **`sgw verify`**: every item passes, and the gateway and dev both report the version the
   project pins.
8. **`git status`**, then commit, your new `*.local` files included (`git add -A`).

### What does not carry over from 0.2

| What | In 0.3 | Section |
|---|---|---|
| An `allow_ips` / `block_ips` range (`a-b`) over 1,024 addresses | **The gateway does not start**; a reload to it is refused. Write a CIDR. `sgw config` names it from 0.3.0-alpha.9; an older gateway's does not, so look before the move | [0.3.0-alpha.9](#030-alpha9-a-range-over-1024-addresses-is-refused-prerelease) |
| `SEKIMORE_CORE` in the gateway's compose environment with any value but `rust` (`python` was for 0.3.0-alpha.7; 0.2 never read it) | **The gateway does not start.** Remove the line | [0.3.0-alpha.8](#030-alpha8-the-gateway-has-no-python-prerelease) |
| An `sgw` older than 0.3.0-alpha.5 (every 0.2 `sgw`) | `sgw gw db-stats`, `sgw gw reload-follow` and the other log and reload commands fail, and `sgw recreate` never sees the gateway ready. Install the 0.3 `sgw` first | [0.3.0-alpha.8](#030-alpha8-the-gateway-has-no-python-prerelease) |
| A Dockerfile that installs languages the way of the template before 0.2.73 (`mise use -g` as the user, copied to `installs-default`), or writes under `/usr/local/share` | Must change: languages live in `/opt/mise`. The template's own install since 0.2.73 (languages in `/opt/mise`, Rust in `/opt/rustup`) carries over unchanged | [0.3.0-alpha.2](#030-alpha2-languages-live-in-optmise-prerelease) |
| `python`, `pip`, `python -m src.maint` by hand in `sgw shell` | Gone. `sekimore-relay maint …`; its `--help` and refusal wording are not argparse's | [0.3.0-alpha.5](#030-alpha5-the-base-image-is-also-on-debian-13-prerelease), [0.3.0-alpha.8](#030-alpha8-the-gateway-has-no-python-prerelease) |
| The Web UI | No `/docs`, `/redoc`, `/openapi.json`, no per-request access log. A read-only repository lists only its reads; a proxy row with an unknown Squid result is shown as `UNKNOWN`, not blocked | [0.3.0-alpha.4](#030-alpha4-the-web-ui-moves-into-sekimore-relay-serve-and-the-sidecar-template-is-go-prerelease) |
| The log database | `proxy_logs` keeps lines 0.2 dropped (an unknown result, an unparsed or undecodable line), marked in a new `note` column; `firewall_blocks` keeps a whole IPv6 address. Only a script that reads the database sees it | [CHANGELOG](CHANGELOG.md) 0.3.0-alpha.9 |
| A reload | Now applies `proxy.direct_egress`, `proxy.no_proxy`, `resolve_deny_cidrs` and `resolve_allow_cidrs`, which 0.2 left at their old value; a save by rename is seen | [0.3.0-alpha.6](#030-alpha6-the-gateway-image-is-smaller-and-a-reload-applies-more-prerelease), [0.3.0-alpha.7](#030-alpha7-the-rust-core-is-the-default-prerelease) |
| GitHub Enterprise Server with Actions storage on a private address | `ci log` is refused | [0.3.0-alpha.3](#030-alpha3-sidecar-text-is-checked-and-recreate-starts-sidecars-prerelease) |
| A split-DNS name for the upstream proxy | Looked up by the Rust resolver (musl); if it stops resolving, report it | [0.3.0-alpha.7](#030-alpha7-the-rust-core-is-the-default-prerelease) |
| A `config.yml` that uses rare YAML 1.1 features | Explicit tags (`!!str`, `!`), a recursive alias, a plain scalar folded across lines, a byte-order mark inside the file, non-ASCII digits in a port or `reload`, an integer beyond 128 bits: read differently or refused. A file written from the sample has none | — |

### Going back to 0.2

The gateway's volumes stay. The secret store has the same format on both lines, and 0.2 ignores
the column 0.3 adds to the log database; the copy from [Before you start](#before-you-start) is
there if anything goes wrong.

```sh
sgw self-update --version 0.2.88     # the newest 0.2 (0.2.88 or later)
git switch <your 0.2 branch>          # the pins and files as they were
sgw recreate
sgw unlock
```

Then Rebuild Container, and `sgw verify`.

- **Not `sgw update --apply --to 0.2.88`.** `sgw update` does not move a project down a line: from
  0.3.0-beta.2 it refuses before installing anything and prints the steps above. A 0.3.0-beta.1
  `sgw` installs the 0.2 `sgw` first, which then stops: the 0.2.87 one with `… is not pinned to an
  X.Y.Z tag`, a later one with the steps above. The project is unchanged either way, and the
  `sgw` that is left is the 0.2 one: go on with `git switch`.
- **The `sekimore-github` sidecar container.** 0.3 runs it beside the gateway; the 0.2 files do
  not define it. From 0.2.88, `sgw recreate` removes it (with any other container of this compose
  project whose service the files no longer define). With the 0.2.87 `sgw` it stays, and comes
  back with Docker: `docker compose` warns `Found orphan containers (<project>-sekimore-github-1)`.
  Remove it by hand, then the volume it shared with the gateway:
  ```sh
  docker rm -f <project>-sekimore-github-1
  docker volume ls -q --filter name=sekimore-sidecars-
  docker volume rm sekimore-sidecars-<id>
  ```

---

## 0.1.0 the relay arrived

**The relay is opt-in.** If `config.yml` has no `domain_handlers` and no `relay`, the relay
does not start, and the gateway behaves as in 0.0.x: DNS filtering, the firewall and Squid
are unchanged. No configuration key was removed or renamed. `allow_domains`,
`block_domains`, `allow_ips`, `block_ips`, `proxy`, `network` and `database_path` are all
still parsed. To move to a newer version without the relay, raise the image tag and run
`mise run gw:recreate`.

To adopt the relay, see [Adopting the relay from 0.0.x](#adopting-the-relay-from-00x).

### Adopting the relay from 0.0.x

The relay requires components that a 0.0.x setup does not have. The relay's part of the setup
is in a separate overlay compose file, so three additions are needed:

1. `domain_handlers` and `relay` in `config.yml`
   (the end of [`config/config.sample.yml`](config/config.sample.yml)
   is the current template)
2. A copy of [`docker-compose.relay.yml`](examples/sgw-sample/.devcontainer/docker-compose.relay.yml),
   listed in `dockerComposeFile` in `devcontainer.json` **after** `docker-compose.yml`.
   This file contains the ssh-agent mount and the disposable-key volume
3. `.env.sample` copied to `.env`, with the project name and the other values filled in (the
   overlay reads it)

Then run `mise run gw:unlock`, `gw:login`, `dev:signing-key` and `relay:verify`, in that order.

To stop using the relay, remove the overlay from `dockerComposeFile` and delete `domain_handlers`
and `relay` from `config.yml`. The gateway then behaves as 0.0.x did.

With all of these additions, the `.devcontainer/` differs substantially from a 0.0.x setup, so
**it is faster to copy the template again and carry over `allow_domains` and the other
settings.**

The breaking changes in the later sections of this guide (0.1.9, 0.2.7 and others) affect only
setups that have used the relay since 0.1.x. A move from 0.0.x configures the relay from
scratch with the current template, so none of them applies.

## 0.1.9 permissions moved

`relay.allow_tags` and `relay.allow_delete` are deprecated. **The relay still reads them**:
at start-up, it logs a warning and folds them into the `relay.project` defaults. Nothing
breaks if you leave them in place. To migrate, write the following:

```yaml
relay:
  project:
    tags: ["*"]        # was relay.allow_tags: true
    delete: true       # was relay.allow_delete: true
```

## 0.2.7 declare your Projects boards (breaking)

**If you use Projects v2, you must act.** If you do not list the boards that this project
may access, the relay refuses **every** Projects operation. A board's node ID is opaque and
does not identify the board's owner. Without a list, the agent could therefore reach any
board that the upstream token can see.

```yaml
relay:
  project:
    boards:
      - { org: acme, number: 3 }       # github.com/orgs/acme/projects/3
      - { user: someone, number: 1 }   # github.com/users/someone/projects/1
```

If you do not use Projects, no action is required.

The same release renamed `handler: git-relay` to `handler: github`. The old name
**still works as an alias**, so you do not need to edit it.

## 0.2.13 a window for config reloads

The default is `auto`, which keeps the previous behavior. However, the dev container can
write to `config.yml`, so **close the reload window before you hand work to an agent**:

```yaml
reload: manual        # or a duration, e.g. 30m
```

```bash
mise run gw:reload-freeze    # close the window now
mise run gw:reload-status    # show whether the window is open or closed
```

These commands require the three `gw:reload-*` tasks in `mise.toml`. The sample contains
them.

## 0.2.15 a secret store appeared

`mise.toml` needs the unlock tasks, and `sgw.sh` needs the **`gw-tty`** branch. `gw-tty`
connects the passphrase prompt to a terminal. The plain `gw` branch passes `-t` only when
stdout is also a terminal. A task runner turns stdout into a pipe, so without `gw-tty` the
prompt has no terminal.

Copy both from the sample:

```bash
diff -u <base>/examples/sgw-sample/mise.toml mise.toml
diff -u <base>/examples/sgw-sample/.devcontainer/scripts/sgw.sh .devcontainer/scripts/sgw.sh
```

The required tasks are `gw:unlock`, `gw:lock`, `gw:store-status` and `gw:passphrase`.

## 0.2.18 the store can be backed up

Add `gw:store-export` and `gw:store-import` to `mise.toml`. An export does not require the
key, so you can export a locked store. The export remains sealed, but **the passphrase is
the only protection for it**.

## 0.2.19 unlocking became required

**The upstream API token is now stored in the secret store, so the relay cannot reach the
GitHub API until you unlock the store.** git push and pull are not affected because they
use SSH.

- Run `mise run gw:unlock` **every time** the gateway is recreated or restarted. The key
  exists only in memory.
- `whoami`, `check` and `logout` now require the relay to be running, because they use its
  control socket.
- The relay moves an existing `/data/relay/upstream_token` into the store the first time
  it reads the file, and then deletes the file. **No manual step is required.**

If you skipped 0.2.15, you cannot proceed here: you have no `gw:unlock`, and a
`gw:unlock` that you add does not work without `gw-tty`. Complete the 0.2.15 section first.

The same release refuses a push that moves a tag that the upstream already advertises.
**Creating a new tag is not affected**, so your release process does not change.

## 0.2.20 tasks come from the gateway now

**This step is optional, but doing it once is recommended.** The image contains its own
`gw:*` tasks, so a project no longer needs to keep a copy of them.

The sample (`examples/sgw-sample/`) already uses this layout, so a new project can start
from it. For an existing project, add `gw:sync-tasks` and run it once:

```toml
# mise.toml — the one task you keep. It cannot come from the image, because it is the task that fetches from the image
[tasks."gw:sync-tasks"]
description = "Pull the gw:* tasks out of the running gateway (after gw:recreate)"
run = "bash \"$SGW\" gw cat /usr/local/share/sekimore/gateway.mise.en.toml > \"$MISE_PROJECT_ROOT/.devcontainer/gateway.mise.toml\" && echo wrote"
```

```bash
mise run gw:sync-tasks      # .ja.toml also works; the only difference is what `mise tasks` prints
```

```toml
# mise.toml — delete the gw:* tasks and keep your own
[task_config]
includes = [".devcontainer/gateway.mise.toml"]

[env]
SGW = "{{config_root}}/.devcontainer/scripts/sgw.sh"
```

Extract the tasks again after each `mise run gw:recreate`. The tasks then always match the
running gateway. This prevents the drift that made the 0.2.15 and 0.2.19 upgrades above
easy to get wrong.

You still own `sgw.sh`, and it must still contain `gw-tty`. The header of the shipped task
file lists the four `sgw.sh` primitives that the tasks use.

**Commit the extracted file.** `mise` **silently ignores a missing include file**, with no
error and no warning. If you add the file to `.gitignore`, none of the `gw:*` tasks exist
for the next person who clones the repository, and nothing reports it. Committing the file
also makes a gateway upgrade visible in `git diff`, which is the only place where it is
visible.

## 0.2.22 the proxy credential moved into the store

**This section applies only to a gateway behind a corporate proxy that requires a
password.** If your gateway is not behind such a proxy, no action is required.

The dev container can read `upstream_proxy_username` and `upstream_proxy_password` in
`config.yml`, and the `SEKIMORE_UPSTREAM_PROXY_*` variables: `config.yml` is in the
worktree, and `.devcontainer/.env` is the agent's own `env_file`. Store the credentials in
the secret store instead:

```bash
mise run gw:proxy-credential -- set     # prompts for the username and password on the terminal
```

Then remove the two keys from `config.yml` and the two variables from the place where you
set them, and run `mise run gw:recreate`. If you leave them in place, the gateway **still
reads them**, so this is not a breaking change. However, only removing them closes the
exposure.

Because the store is sealed at start-up, two things follow:

- Squid runs **without** upstream authentication until you run `mise run gw:unlock`, and
  picks up the credentials automatically once the store is unlocked. The gateway still
  starts behind a proxy that rejects anonymous requests, because no gateway traffic goes
  through the proxy before the store is unlocked.
- `gw:proxy-credential` is a gateway task. It becomes available through the include
  ([0.2.20](#0220-tasks-come-from-the-gateway-now)) after you run `mise run gw:sync-tasks`.

0.2.21 and 0.2.23 – 0.2.26 require no action.

## 0.2.27 tags have to be signed

**This section applies only to a project whose `tags:` globs allow the agent to push
tags.** For any other project, no action is required.

A pushed tag must now be an annotated tag object that carries a signature, created with
`git tag -s` in any format that git supports (OpenPGP, SSH or X.509). The relay refuses a
lightweight tag (`git tag v1`) and an unsigned annotated tag (`git tag -a`) with
`[remote rejected]` and a message that states the reason. The relay checks that a signature
is *present*, not who made it.

The dev container already signs tags: `agent-setup.sh` sets `tag.gpgsign true` with the
agent's SSH signing key, so both `git tag -s` and a plain `git tag -a` produce signed tags
there. The check catches a tag that bypasses this setup, for example one made with
`-c tag.gpgsign=false` or from a shell without the setup. The gateway's own first `v0.2.18`
tag was pushed in this way.

To disable the check, add one line at any configuration layer:

```yaml
# .devcontainer/config/config.yml
relay:
  project:
    signed_tags: false          # or under upstreams.<domain>, or on one entry of repos[]
```

Then run `mise run gw:recreate`. `mise run gw:check` shows the effective value for each
repository (`signed_tags=true|false`).

0.2.23 – 0.2.26 require no action.

## 0.2.28 Dependabot alerts are optional

**No action is required unless you want to use Dependabot alerts.** This release adds two
permission keys: `security:read` (list and view the repository's Dependabot alerts) and
`security:dismiss` (dismiss an alert with a reason, or reopen it). No existing
configuration grants either key.

To enable them:

```yaml
# .devcontainer/config/config.yml
relay:
  project:
    permissions:
      - security:read
      # - security:dismiss      # hiding a vulnerability is a separate authority; grant it deliberately
```

Then run `mise run gw:recreate`, **and run `mise run gw:login` again**. The alerts API
requires the `security_events` OAuth scope, which logins before 0.2.28 did not request.
Without that scope, `sekimore security alerts` receives a 403 response from GitHub.

## 0.2.29 unattended unlock is available

**No action is required unless you want unattended unlock.** `mise run gw:unlock` is
unchanged, and a host that stores no passphrase behaves exactly as before.

Run `mise run gw:sync-tasks` to get the two new tasks. Then run the following once on each
host:

```bash
mise run gw:keychain-set     # prompts for the passphrase and stores it in this host's keychain
```

After that, `mise run gw:recreate` unlocks the store automatically. After a
`docker restart`, run `mise run gw:unlock-auto` to unlock the store without typing the
passphrase.

The tasks look for the passphrase in the following locations, in this order. `<project>` is
the name of the directory that `MISE_PROJECT_ROOT` points to, so two projects on one host
have separate entries.

| Host | Location | What ties the passphrase to this machine |
|---|---|---|
| macOS | Keychain, service `sekimore-gw`, account `<project>` | Your login. The keychain is locked until you log in. |
| Linux desktop | Secret Service (`secret-tool`), `service=sekimore-gw project=<project>` | Your login session |
| Server | `/etc/sekimore/<project>.passphrase.cred`, read with `systemd-creds decrypt` | The TPM or the host key. A copy of the disk does not contain a usable passphrase. |
| Server, last resort | `/etc/sekimore/<project>.passphrase`, owned by root, mode 0600 | **Nothing.** Anyone who can read the file has the passphrase. |

On a host that has neither keychain, `gw:keychain-set` prints the exact commands for the
two server options. Keep the mode of `/etc/sekimore` itself at 0755: the task uses
`sudo -n` only after it finds the file without sudo, and it never prompts for a sudo
password, because `gw:recreate` must not hang while it waits for one.

This `/etc/sekimore` is on the **host**. The gateway has a directory with the same name
inside its container (its `config.yml` is there). Do not mount the host's directory into
the gateway: doing so would give the gateway the passphrase that this design keeps away
from it.

This release does **not** change two things:

- The gateway learns nothing new. The host reads the passphrase and pipes it into
  `sekimore-relay unlock --stdin`. The passphrase still arrives over the control socket,
  which the dev container does not mount, and nothing inside the gateway can search for it.
  The passphrase is still the only protection for an export.
- You still type the first passphrase. `unlock --stdin` refuses a store that has never been
  initialized, because you choose the first passphrase rather than recall it, and the
  prompt asks for it twice.

To keep the gateway locked after a recreate, on one host or on all hosts, run:

```bash
SGW_NO_AUTO_UNLOCK=1 mise run gw:recreate
```

To look for the passphrase file in a directory other than `/etc/sekimore`, set
`SGW_PASSPHRASE_DIR`.

## 0.2.29 one signing key per person

**This step is optional, and nothing changes if you skip it.** Without
`relay.signing_key`, the dev container generates its own signing key as before.

The generated key is disposable, but a signing key must not be. You register a signing key
with GitHub by hand, and deleting it removes the Verified badge from every commit it has
signed. If the keys volume is wiped, the key is not regenerated; it is lost, and every
later commit is signed by a key that GitHub does not know. Nothing reported this, because
`commit.gpgsign` was set unconditionally and nothing checked whether the key was
registered.

To adopt the replacement (one key per person, registered once):

1. Create the key on your machine if you do not already have one for this purpose. **Do
   not use your own signing key**: a separate key keeps AI commits distinguishable in the
   history.

   ```bash
   ssh-keygen -t ed25519 -C "sekimore AI signing key" -f ~/.ssh/sekimore_signing
   ssh-add ~/.ssh/sekimore_signing          # add --apple-use-keychain on a Mac
   ssh-keygen -lf ~/.ssh/sekimore_signing.pub   # prints the SHA256:… fingerprint
   ```

2. Register the **public** key with GitHub once: Settings → SSH and GPG keys →
   New SSH key → Key type: **Signing Key**.

3. Add the fingerprint to `.devcontainer/config/config.yml`:

   ```yaml
   relay:
     signing_key:
       fingerprint: "SHA256:…"     # from step 1
   ```

   Your other keys can stay in the same agent. The relay gives the dev container a
   *filtered* socket that responds only for this fingerprint and signs nothing except git
   signatures. The other keys remain invisible, and the socket cannot be used for
   authentication.

4. Add the socket's volume to **both** services in
   `.devcontainer/docker-compose.relay.yml` (the sample already contains it):

   ```yaml
   services:
     sekimore-gw:
       volumes:
         - sekimore-signing:/run/sekimore
     dev:
       volumes:
         - sekimore-signing:/run/sekimore

   volumes:
     sekimore-signing:
       name: sekimore-signing-${DEVCONTAINER_ID}
   ```

5. Run `mise run gw:recreate`, and then run Rebuild Container. Confirm that the key is in
   use:

   ```bash
   mise run gw:check     # prints "signing key: in the host agent (…)"
   ```

   Inside the dev container, `ssh-add -l` now lists **exactly one** key: the signing key,
   through the filtered socket. If your `mise.toml` contains the 0.1.x `relay:verify`
   task, which fails when `ssh-add -l` succeeds, replace that block with the following:

   ```bash
   echo "== dev: only the gateway's filtered signing key may be reachable"
   n=$(bash "$SGW" dev ssh-add -l 2>/dev/null | grep -c . || true)
   if [ "$n" = 1 ]; then
     echo "OK: exactly one key (the signing key, via the gateway's filtered agent)"
   elif [ "$n" = 0 ]; then
     echo "OK: no ssh-agent in dev"
   else
     echo "❌ FAIL: ssh-add -l lists $n keys inside dev — the operator's keys are exposed to the AI. Reopen with: mise run vscode"
     fail=1
   fi
   ```

The old `~/.ssh/sekimore/signing_ed25519` is not deleted. It signed commits that are in the
history, and its public key must stay registered with GitHub for those commits to keep
their Verified badge.

**`signing: required`** is a separate, optional setting. With it, the relay refuses a push
to a branch if any commit in the push has no signature. This check would have detected the
unregistered-key problem twenty commits earlier. The default is `optional`, so the
behavior of existing projects does not change.

```yaml
relay:
  project:
    signing: required     # or per upstream, or per repos[]
```

Enable it only after step 5 succeeds: if you enable it without a key, the relay refuses
every push.

`required` also **requires the upstream API**. At the point where the pushed history leaves
the pack, the relay asks the upstream whether it already has that commit. Without this
query, a commit hidden behind a delta cannot be distinguished from inside the pack. The
gateway must therefore be unlocked (`mise run gw:unlock`) and logged in. Otherwise, pushes
fail closed, and the message states which condition is missing.

## 0.2.37 the gateway needs pid: host

**Every project must act.** Until now, the agent was confined only inside the containers. A
root process in dev could run `ip route replace default via <bridge .1>` and leave through
Docker's own NAT, around every filter the gateway runs. From 0.2.37, the gateway adds two
FORWARD rules to the host's `DOCKER-USER` chain: traffic from the internal bridge may stay
on that bridge, where the gateway is, and anything leaving it is dropped. The gateway
enters the host's namespaces with `nsenter` to add them, so it needs the host's PID
namespace.

Add `pid: host` to the `sekimore-gw` service in `.devcontainer/docker-compose.yml` (the
sample already contains it). Do not add it to `dev`.

```yaml
services:
  sekimore-gw:
    privileged: true
    pid: host                 # the FORWARD rules that confine dev live in the host's DOCKER-USER chain
```

Then run `mise run gw:recreate`. Without `pid: host` the gateway still starts, but the agent
is **not** confined.

To confirm that the rules are in place, read the gateway's log:

```bash
docker logs "$(bash .devcontainer/sgw/sgw.sh id sekimore-gw)" 2>&1 | grep 'FORWARD enforcement'
```

It prints "Host-side FORWARD enforcement in place". Without `pid: host`, it prints
"Host-side FORWARD enforcement is not in place" and the reason.

`mise run relay:verify` also checks the bypass itself: from dev, it adds a host route
through the bridge's own router and expects the connection to fail.

0.2.30 – 0.2.36 require no action.

## 0.2.44 a ProxyJump bastion's host key has to be known

**This section applies only if an upstream in `config.yml` has `ProxyJump` in its
`relay.ssh_options`.** Without a bastion there is nothing to do.

Until now the jump hop was reached with whatever the relay's ssh defaults allowed. From 0.2.44
every hop, the bastion included, is verified with `StrictHostKeyChecking yes` against the
upstream's known_hosts. A bastion whose key is not there no longer prompts and no longer passes:
git through the relay fails closed, with the keyscan command to run.

Run one of the following once after `mise run gw:recreate`:

```bash
mise run gw:login          # fetches the missing bastion keys, shows the fingerprints, asks yes/no
```

or, to take the keys without logging in again:

```bash
docker compose exec sekimore-gw sekimore-relay keyscan <bastion> --port <port>
docker compose exec sekimore-gw sekimore-relay keyscan <upstream-host> --port <port> --upstream <domain>
```

The second one goes through the bastion, so run it after the first.

0.2.38 – 0.2.43 require no action. Neither does [0.2.46](#0246-the-base-image-moved-into-sekimore-gw); it only says where the files come from now. [0.2.47](#0247-sgw-is-available) requires no action either; it only adds `sgw` beside the mise tasks. Nor does 0.2.48; it only fills in what 0.2.47 promised.

## 0.2.45 `gw:login` asks on a terminal and stops without a host key

**This section applies only if an upstream in `config.yml` needs a host key the gateway has not
saved yet** — a `ProxyJump` bastion, or an upstream whose key was never scanned.

`gw:login` now takes the host keys it needs before the device flow and asks yes/no on a terminal.
When a key it needs was not saved — the question was declined, there was no terminal, or the scan
failed — the login stops with a non-zero exit instead of handing out a token git cannot use.

Run `mise run upgrade:apply` to get the new task file, then `mise run gw:login` again.

To skip the question, take the keys first:

```bash
mise run gw -- keyscan <bastion> --port <port> --upstream <domain>
mise run gw -- keyscan <upstream-host> --port <port> --upstream <domain>
```

The second one goes through the bastion, so run it after the first.

## base 0.2.19 `mise run web` finds the port itself

**If you are upgrading to base 0.2.20, skip this section.** The
[base 0.2.20 section](#base-0220-devcontainersgw-and-mise-run-upgrade) replaces both files
completely.

**This step is optional.** Nothing breaks if you skip it until you change the Web UI's
published port. After that change, the old `web` task opens the wrong address.

The old task contained the port as a literal, but the compose file determines the actual
port. A project where port 8090 is already in use changes the published port, the task
still opens the old port, and `mise run web` reaches nothing, or, worse, another project's
gateway.

This change is not tied to a gateway version. It affects only the sample's own files; the
gateway is unchanged.

Copy both files from the sample. `sgw.sh` gains a `port` branch, and the `web` task in
`mise.toml` calls it:

```bash
diff -u <base>/examples/sgw-sample/.devcontainer/scripts/sgw.sh .devcontainer/scripts/sgw.sh
diff -u <base>/examples/sgw-sample/mise.toml mise.toml
```

After that, `mise run web` prints the URL that it opens, so a wrong port is visible instead
of failing silently.

## base 0.2.20 `.devcontainer/sgw/` and `mise run upgrade`

**Do this once, by hand. After that, run `mise run upgrade:apply` to upgrade.**

The host scripts and tasks move into `.devcontainer/sgw/`, which you no longer own.
`mise run upgrade:apply` replaces the directory completely, and stops instead of
overwriting a file in it that was edited by hand. `mise.toml` keeps only the includes and
your own tasks.

1. If `FROM` uses `latest`, pin the base image to a version. `upgrade` reads the base and
   gateway image tags and cannot update a `latest` tag:

   ```dockerfile
   FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.20
   ```

2. Download `upgrade.sh` and run it to add the remaining files:

   ```bash
   mkdir -p .devcontainer/sgw
   curl -fsSL -o .devcontainer/sgw/upgrade.sh \
     https://raw.githubusercontent.com/Amakata/sgw-devcontainer-base/v0.2.20/share/sgw/upgrade.sh
   bash .devcontainer/sgw/upgrade.sh --sync
   ```

   The script prints the includes that `mise.toml` must contain and the old files that are
   no longer used.

3. Remove everything except your own tasks from `mise.toml`. **Delete the tasks that are
   now distributed**: `vscode`, `vscode:check`, `vscode:restore-agent-env`, `web`, `ps`,
   `down`, `dev:*`, `relay:verify` and `gw:sync-tasks`. A task in `mise.toml` overrides the
   distributed task with the same name, so a stale copy would hide every later fix to that
   task. Keep your own tasks, and add the following:

   ```toml
   [task_config]
   includes = [".devcontainer/sgw/tasks.mise.toml", ".devcontainer/sgw/gateway.mise.toml"]

   [env]
   SGW = "{{config_root}}/.devcontainer/sgw/sgw.sh"
   ```

4. Remove the old layout:

   ```bash
   git rm .devcontainer/scripts/sgw.sh .devcontainer/scripts/vscode.sh .devcontainer/gateway.mise.toml
   ```

5. Run `mise run upgrade`. It should list the versions and report that everything is up to
   date.

`gw:sync-tasks` no longer exists: `mise run upgrade:sync` fetches the gateway's tasks
together with the other distributed files. The task descriptions and the scripts' output
follow `LC_ALL` / `LC_MESSAGES` / `LANG`. To fix the language, set `SEKIMORE_LANG = "ja"`
(or `"en"`) under `[env]`, and then run `mise run upgrade:sync`.

## base 0.2.22 `postStartCommand` runs `.devcontainer/sgw/post-start.sh`

**Change one line in `devcontainer.json`, once.** `mise run upgrade` reports this step
until you complete it.

```json
"postStartCommand": "sh /workspace/.devcontainer/sgw/post-start.sh",
```

`agent-setup` runs under `sudo`, which resets the environment. A variable from `.env`
therefore reached it only if `--preserve-env=` named the variable, and a variable missing
from that list was set but silently ignored. The list was in `devcontainer.json`, which you
own, and it fell behind each time agent-setup gained a new input (for example,
`SEKIMORE_GUIDE_LANG`). `post-start.sh` passes every `SEKIMORE_*` variable that the
container has, and then runs `docker-init.sh` and your
`.devcontainer/scripts/post-create.sh`, as the old line did. Move any other command that you
ran in `postStartCommand` into `post-create.sh`.

You can also delete any comment in `.env` that tells you to add a variable to
`--preserve-env=`.

## base 0.2.26 the credential helper is `post-start.sh`'s

**This step is required if your `post-create.sh` contains
`disable_vscode_credential_helper`: the container fails to start every time until you
remove it.**

On every start, `.devcontainer/sgw/post-start.sh` now removes the HTTPS credential helper
that the VS Code extension writes into `/etc/gitconfig` and `~/.gitconfig`, before your
`post-create.sh` runs. `SEKIMORE_ALLOW_CREDENTIAL_HELPER=1` still keeps the helper.

A project created from an older sample contains `disable_vscode_credential_helper` in its
own `.devcontainer/scripts/post-create.sh`. Delete the function and its call. From base
0.2.29, `post-start.sh` prints a warning about it on every start, but the start still fails
until you remove the copy. The copy is not merely redundant: it ends with
`[ "$changed" = 1 ] && echo …`, which returns 1 when there is nothing to remove. Under
`set -e`, that return value stops `post-create.sh` and therefore the container's start. In
addition, the sample's copy changed `/etc/gitconfig` without sudo, so it never removed the
system-level helper.

## base 0.2.28 `gh` is gone

**This section applies only if something that you run calls `gh`.**

The GitHub CLI is no longer in the image. It reached `api.github.com` through the relay's
443 passthrough, which forwards traffic without reading the requests. A `gh` with a token
could therefore act on GitHub without any of the per-action permissions that the relay
enforces. For example, denying `pr:merge` in `config.yml` did not stop `gh pr merge`, and
`gh` could also act on repositories outside the project.

`sekimore` performs the same operations through the agent API, where the relay checks each
action against the project configuration and records it:

| Instead of | Use |
|---|---|
| `gh pr create` | `sekimore pr create --head <branch> --base <base> --title T --body="…"` |
| `gh pr merge` | `sekimore pr merge --number N` |
| `gh pr view` / `gh pr checks` | `sekimore pr status --number N` |
| `gh issue create` | `sekimore issue create --title T` |
| `gh run view` / `gh run view --log` | `sekimore ci jobs --number N` / `sekimore ci log --number N` |
| `gh release create` | `sekimore release create --tag vX.Y.Z` |

`sekimore guide` lists the other commands. If one of your own scripts requires `gh`,
install `gh` where that script runs. Note that the relay cannot see or refuse anything that
`gh` does.

## base 0.2.40 the dev container learns about the upstream proxy

**This section applies only if `config.yml` sets `proxy.upstream_proxy`.**

Until now nothing in dev knew about the upstream proxy, so ordinary traffic — `curl`, `pip`,
`npm`, a language runtime — left directly instead of going through the gateway's Squid and out
through the proxy. The gateway now writes the proxy's environment, and dev picks it up:

- the gateway writes `/etc/profile.d/sekimore-proxy.sh`, and the same block in `/etc/environment`
  between `# sekimore-proxy begin` and `# sekimore-proxy end`, with `HTTP_PROXY`, `HTTPS_PROXY`,
  `NO_PROXY` and their lowercase twins. `NO_PROXY` lists the `domain_handlers` targets, your own
  `proxy.no_proxy`, `localhost`, `127.0.0.1` and `sekimore-gw`
- base 0.2.40 adds `/etc/skel/zsh-rc.d/10-sekimore-proxy.zsh`, which sources that file. Debian's
  zsh does not read `/etc/profile.d`, and Claude Code and `docker exec` run non-login shells, so
  the rc.d snippet is what makes every shell in dev see it

**If a project already sets its own `HTTP_PROXY`** — in `devcontainer.json`, in the compose file,
in `post-create.sh` or in its own zsh rc.d — remove it, or keep it in step with the gateway's.
Two different values is the failure that is hard to see: one process reaches the proxy and the
next does not. A snippet numbered after `10-` still wins, so a deliberate override keeps working.

What to do:

```bash
mise run gw:recreate       # the gateway writes the files
```

Then **Rebuild Container** (`Dev Containers: Rebuild Container` in the VS Code command palette),
which is what brings in the rc.d snippet: post-create copies `/etc/skel/zsh-rc.d/` only on a create.

How to tell:

```bash
env | grep -i proxy        # in dev: HTTP_PROXY, HTTPS_PROXY, NO_PROXY and the lowercase ones
mise run relay:verify      # on the host
```

`relay:verify` gained `== dev: the upstream proxy is used for ordinary traffic`. It says `SKIP`
when no upstream proxy is configured, and also when the gateway is too old to report its egress
policy — that gateway writes no `HTTPS_PROXY` either, so there is nothing yet to check. Otherwise
it checks that dev has `HTTPS_PROXY`, and that a request that goes around it (`curl --noproxy '*'`)
to an `allow_domains` host fails. If that request succeeds while `proxy.direct_egress` is `deny`,
it is a **FAIL**: dev can leave without the proxy. While `direct_egress` is `allow` it is a
warning, not a failure.

## 0.2.46 The base image moved into sekimore-gw

Nothing to do. The dev-container base image (`ghcr.io/amakata/sgw-devcontainer-base`) is built
from `base/` of the sekimore-gw repository and released from the same tag, so from 0.2.46 on the
base carries the gateway's version number (the base went 0.2.43 → 0.2.46; 0.2.44 and 0.2.45 of the
base do not exist). `mise run upgrade` shows both moving together.

The distributed files (`.devcontainer/sgw/`) now come from `base/share/sgw/` of that repository,
and this guide from its root. An `upgrade.sh` from 0.2.43 or earlier still looks in the former
`Amakata/sgw-devcontainer-base` repository; that repository is archived, but carries a `v0.2.46` tag
holding the new files, so `mise run upgrade:apply` crosses over once and reads from the new place
from then on.

That crossing lands you on 0.2.46, which still has the mise layer. Move on with `mise run upgrade`
/ `upgrade:apply` again to 0.2.51 or later, then [0.2.52](#0252-the-mise-layer-is-gone-sgw-update---apply-removes-it)
replaces the mise layer with `sgw`: two steps from a project older than 0.2.44, not one.

## 0.2.47 sgw is available

Nothing to do. The mise tasks keep working exactly as before; this release takes nothing away.

What is new is `sgw`, the operator's tool on the host, released as a binary beside them. It can be
installed next to the tasks and used from the project directory:

```bash
curl -fsSL https://github.com/Amakata/sekimore-gw/releases/latest/download/install.sh | sh
```

```bash
sgw check       # the relay's configuration and state
sgw verify      # the project's acceptance check
sgw unlock      # unlock the secret store
sgw recreate    # pull the image and re-create the gateway
sgw --help      # every subcommand
```

`init` and `update` are not in this release; a project is still set up and upgraded with the mise
tasks. From 0.2.48 the Release carries the binaries, so the install line above works, and
`sgw init` / `sgw update` exist.

## 0.2.51 postStartCommand is one line: sgw-post-start

**Every project: one line in `.devcontainer/devcontainer.json`.** The dev container's start-up
moved into the image. `sgw-agent setup` (agent-setup.sh ported to the relay's binary, #257) does
what the script did — DNS and the route to the gateway, the proxy environment, the keys, the
project token, known_hosts, `~/.ssh/config`, git's signing settings, the agent guide, the VS Code
credential helper taken out — and `sgw-post-start` runs it as root with the whole environment,
then `docker-init.sh`, then the project's `post-create.sh`. So `postStartCommand` is:

```json
"postStartCommand": "sgw-post-start",
```

`sgw update` names the line when it is missing. A project that keeps
`sh /workspace/.devcontainer/sgw/post-start.sh` still starts: on this base that script hands over
to `sgw-post-start`. `.devcontainer/sgw/post-start.sh` can go once the line is changed.

Nothing else changes for a project. `sekimore` keeps working as the former name of `sgw-agent`.
Rebuild Container after moving the base pin, as always when the base changes.

## 0.2.52 The mise layer is gone; `sgw update --apply` removes it

**Every project: run `sgw update --apply`, then commit.** The host-side mise tasks
(`.devcontainer/sgw/`: `tasks.mise.toml`, `gateway.mise.toml`, `sgw.sh`, `upgrade.sh`,
`vscode.sh`, `post-start.sh`, `MANIFEST`) are no longer distributed. Everything they did is a
`sgw` command (`sgw --help`). `sgw update --apply` on this version:

- removes `.devcontainer/sgw/` (only when it holds nothing but those files)
- takes the `includes` of `.devcontainer/sgw/` and the `SGW` line out of `mise.toml`; your own
  tasks stay. When nothing of yours is left, it says so: `git rm mise.toml`
- makes `postStartCommand` the one line `sgw-post-start` when it still named
  `.devcontainer/sgw/post-start.sh` (that file is gone)
- writes `sgw.toml` beside `.devcontainer/`: sgw's record of the template files as it wrote them,
  so later updates can tell a file you edited from one a new version changes

`mise run …` no longer exists on the host. The dev container's own `mise` is untouched.


## 0.2.55 A push that does not fast-forward is refused

The relay refuses a push that moves a branch to a commit that does not descend from its current
tip — a rebase, a reset, an amend of a commit already pushed — unless the repository allows it.
Before, it let every such push through and left it to the upstream's branch protection.

Nothing to do unless the agent rewrites branches it pushed. Where it does, either push the
rewritten history as a new branch (`refs/for/<base>` makes one), or allow it:

```yaml
relay:
  project:
    force_push: true        # or per upstream / per repo, like delete
```

`sekimore-relay check` shows `force_push=` per repository.

## 0.2.58 The post-create.sh guard lets the signing key through

The template's `.devcontainer/scripts/post-create.sh` stopped every correctly set up container:
its guard took the gateway's signing agent, which lists the AI signing key, for the operator's
forwarded key, and `postStartCommand` exited 1. The guard now stops only on a key other than
`SEKIMORE_SIGNING_KEY`.

Nothing to do unless you edited `post-create.sh`: `sgw update --apply` replaces an unedited one.
An edited one gets the new template beside it as `post-create.sh.sgw-new`; merge the guard's
`signing_fp=` and `if keys=…` lines into yours by hand, then delete the `.sgw-new` file.

## 0.2.60 config.yml is yours, and config.sample.yml is the template

`.devcontainer/config/config.yml` was playing two parts: the file you edit, and the template
`sgw init` writes. That made `sgw update --apply --force` overwrite it — with the permission
list, the repository list and the allowlist in it, that cuts the agent off from GitHub. The two
parts are now two files:

| File | Owner |
|---|---|
| `.devcontainer/config/config.sample.yml` | **Not you.** Every key there is, with its default. `sgw update` keeps it current. |
| `.devcontainer/config/config.yml` | You. `sgw update` never writes it, with `--force` or without. |

`sgw update --apply` writes the sample the first time you run it on this version. Commit it:

```
sgw update --apply
git add .devcontainer/config/config.sample.yml sgw.toml
git commit
```

`sgw.toml` records the sample in place of `config.yml`, which it should never have recorded: the
sha it held was the template's while your file differed, so `config.yml` read as changed for ever.

If a `.devcontainer/config/config.yml.sgw-new` is sitting beside your file from an earlier
update, delete it. That is what `update` used to leave when the template's `config.yml` had
moved and yours had too; the sample takes its place and is kept current from now on.

From here on, diff the two after an upgrade to see what a version added:

```
diff .devcontainer/config/config.yml .devcontainer/config/config.sample.yml
```

`sgw init` writes both, so a new project still gets a `config.yml` it can run with.

## 0.2.64 The configuration listing moved from `sgw check` to `sgw config`

`sgw check` (`sekimore-relay check`) printed the configuration and the state together. They are
now two commands:

| Command | Prints |
|---|---|
| `sgw config` (`sekimore-relay config`) | What the configuration resolves to: upstreams, targets, permissions, repos, boards. No network. |
| `sgw check` (`sekimore-relay check`) | The state only. Exits 1 when a state needs a human. |

`sgw verify` prints a passing item as one line, and details only for a failure or a warning.

Nothing to do unless a script reads `check`'s output. A script that read configuration lines
from `check` (permissions, `force_push=`, `egress:`) should read `config`. A script that runs
`check` should expect exit 1 when a state is red.

## 0.2.66 `sgw check` exits 1 on a missing value

A per-person value (`values:`) that is missing, locked or unavailable is now red, so `check` exits 1
and `sgw verify` warns. A script that runs `check` and expected exit 0 with such a value should set
the value (`sgw var set <name>`) or expect exit 1.

## 0.2.67 Languages can be baked into the image

Nothing to do. A project can now install languages into the base's read-only system directory
`/opt/mise` in its own Dockerfile; see [docs/languages.md](docs/languages.md).

After updating, `sgw verify` may warn that `codex` is an old copy in the mise-store volume. It
gives the command that removes it.

## 0.2.68 Prebuilt language images

Nothing to do. Prebuilt PHP 8.3 and Python 2.7 images (`ghcr.io/amakata/sgw-lang-<lang>`) can be
copied into a project's image; see [docs/languages.md](docs/languages.md).

`sgw update` now also reports a newer `sgw-lang-*` tag in the project's Dockerfile within the line
it tracks, and `--apply` writes it.

## 0.2.69 The host's credentials stay out of dev

The template's `.devcontainer/devcontainer.json` now tells VS Code not to let dev ask the host for
its credentials: no Docker credential helper (the host's registry logins), no Git credential
helper, and no Git answers from VS Code's GitHub sign-in. Without these settings, any process in
dev can ask the host for them. `sgw verify` warns until they are in.

Nothing to do unless you edited `devcontainer.json` (`sgw update` reports it as edited): add these
four lines to `customizations.vscode.settings`, then Rebuild Container.

```jsonc
"dev.containers.dockerCredentialHelper": false,
"dev.containers.gitCredentialHelperConfigLocation": "none",
"git.terminalAuthentication": false,
"github.gitAuthentication": false
```

On base 0.2.67 – 0.2.68, a mounted mise-store volume could leave `~/.local/share/mise` owned by
root, and the template's `mise reshim` then stopped `postStartCommand`. The base now creates the
user's mise directories, and `sgw-post-start` takes the directory back. If you edited
`post-create.sh`, make its `mise reshim` non-fatal:

```sh
mise reshim || echo "WARNING: mise reshim failed; check who owns ~/.local/share/mise"
```

If your Dockerfile moved mise to `/opt/mise`, also create the user's directories as the user:

```dockerfile
RUN mkdir -p "$HOME/.local/share/mise/installs" "$HOME/.local/share/mise/shims"
```

## 0.2.71 Claude Code, Codex and the skills come from your image

The base image no longer contains Claude Code, Codex or the Anthropic skills (pptx, docx, xlsx,
pdf): Claude Code and the skills are not ours to redistribute in a public image, and Codex goes
with them. The base has a script instead, `sgw-install-ai`, which downloads them when your
project's image is built.

**Everyone.** Your `.devcontainer/Dockerfile` needs these lines after its `FROM`. `sgw update
--apply` adds them when it moves the base past this release; check they are there, commit, then
Rebuild Container.

```dockerfile
USER root
RUN sgw-install-ai
USER vscode
```

Without them the dev container has no `claude` and no `codex`, and `sgw verify` warns.
`sgw-install-ai claude codex skills` installs only the ones you name. To go without them, remove
the lines after the update; `sgw update` adds them only once.

## 0.2.84 The Squid template is read from where the template mounts it

Two changes to the Squid configuration the gateway generates from your Squid template
(`.devcontainer/config/squid/squid.conf.template`, a file you own).

The gateway now also reads the template from `/etc/squid/templates/squid.conf.template`, where the
template's compose mounts it. Before, it looked only at `/etc/squid/squid.conf.template`, so a
project made from the template ran Squid on the distribution's default configuration, which
refuses every request. After the update, Squid runs the generated configuration and the proxy
starts to work; `sgw verify` now checks it.

A request to an address in `resolve_allow_cidrs`, or on the gateway's own network, is now
decided by `allow_domains` like a request to any other address. The generated rule is
`http_access deny denied_destinations !allowed_destinations`, an exception to the address deny only.

**Only if your template contains `http_access allow allowed_destinations`:** remove that line. The
gateway refuses a template that has it, names the line in its log, and does not write Squid's
configuration. The `http_access` lines for destinations come from the generated block, so a
template that does not write them needs nothing.

## 0.2.85 pr merge checks the pull request's base and head

`pr merge` now looks the pull request up before merging it, and refuses two kinds it merged before:

- **A base outside `bases`.** `bases` already limited which base a pull request could be opened
  against or moved to; a merge into another base went through. A project that relied on the agent
  merging into a branch not in `repos[].bases` adds that branch to `bases` (a glob works).
- **A head the agent could not have opened from**: a branch outside `push`, or one in a fork. A
  project that relied on the agent merging someone else's pull request — a teammate's branch, a
  dependency bot's — sets `merge_any_head: true` for that repository:

```yaml
relay:
  project:
    repos:
      - { name: Org/App, mode: read-write, bases: [main, release/*], merge_any_head: true }
```

`merge_any_head` can also be set for the whole project or per upstream, like `delete_merged_branch`.
Nothing to do if the agent merges only the pull requests it opened, against a base in `bases`.
`sekimore-relay config` shows `merge_any_head=` per repository, and `sgw-agent whoami` says so
where it is on.

## 0.2.87 `sgw update` stays on the project's line

Nothing in your files changes. From this release, `sgw update` — with `--apply` too, and the
self-update it starts with — stays on the line the project's pins are on: a 0.2 project moves to
the newest 0.2.x, never to 0.3. When a newer line is out, it says so in one line, with the command
that moves there (`sgw update --to 0.3`) and the UPGRADING to read first. Moving down a line takes
the version in full (`sgw update --to 0.2.87`). A prerelease is taken only when named in full:
`sgw update --apply --to 0.3.0-beta.2` installs that `sgw` and moves the project to it, and
`--to 0.3` while 0.3 has only prereleases names the newest one and stops. `sgw self-update` without
`--version` stays on its own line as well.

**An `sgw` older than 0.2.87 still moves to the newest release, whatever its line.** Now that
0.3.0 is published, `sgw update --apply` with such an `sgw` installs the 0.3.0 `sgw` in its place
and runs again as it. The 0.3.0 `sgw` writes nothing in a 0.2 project: it says that the project is
on 0.2, names the install command of the 0.2 `sgw`, and exits 1. The project is unchanged. Take
0.2.88 by name instead: `sgw self-update --version 0.2.88` (or install.sh with
`--version 0.2.88`), then `sgw update --apply`. To move to 0.3, see
[From 0.2 to 0.3](#from-02-to-03).

## 0.2.88 `sgw` moves between lines safely

Nothing in your files changes. Take it before you move to 0.3: `sgw update --apply`. The 0.2.87
`sgw` cannot read a 0.3 project's pins (`not pinned to an X.Y.Z tag`), replaces itself before it
finds out that a move goes down a line, and leaves a 0.3 sidecar container running after you go
back to 0.2. From 0.2.88:

- `sgw update --to 0.3.x` (and `--notes --to 0.3.x`) says that this `sgw` cannot show 0.3's file
  list and UPGRADING sections, and where to read them (the 0.3 line's UPGRADING, "From 0.2 to 0.3").
- `sgw update --notes --since X.Y.Z` prints the UPGRADING sections from a version on.
- `sgw update --to <a lower line>` refuses before it installs anything, and prints the way back.
- `sgw recreate` removes the containers of services the project's compose files no longer define:
  the 0.3 `sekimore-github` sidecar after a `git switch` back to 0.2.

## 0.3.0-alpha.1 The GitHub API can run in a sidecar (prerelease)

A prerelease of the 0.3 line. **Coming from 0.2:** follow [From 0.2 to 0.3](#from-02-to-03): the
0.3 `sgw` first, the order of the steps, what does not carry over, and how to go back.

`sgw update --apply` adds the `sekimore-github` service and the `sekimore-sidecars` volume to
`.devcontainer/docker-compose.relay.yml`. If you edited that file, merge them in from
`docker-compose.relay.yml.sgw-new`. The service idles until `config.yml` names it.

Nothing else to do: without `relay.sidecars.github` the gateway serves the API itself, as in 0.2.
To send the agent's API calls through the sidecar, copy the `relay.sidecars.github` block from
`config.sample.yml` into `config.yml`, then `sgw recreate`.

## 0.3.0-alpha.2 Languages live in /opt/mise (prerelease)

A prerelease of the 0.3 line, installed the same way as 0.3.0-alpha.1 (`--version 0.3.0-alpha.2`).

The base image no longer gives `/usr/local/share` to `vscode`, and the template no longer copies
`installs-default` into the mise-store volume. A project whose Dockerfile installs languages the
0.2 way, or writes under `/usr/local/share`, must change it: see
[Moving to 0.3](docs/languages.md#moving-to-03). The mise-store volume may still hold the old
copies and they win over the image's; start it empty once.

Nothing to do for a project whose Dockerfile installs nothing of its own.

## 0.3.0-alpha.3 Sidecar text is checked, and recreate starts sidecars (prerelease)

A prerelease of the 0.3 line, installed the same way as 0.3.0-alpha.1 (`--version 0.3.0-alpha.3`).

- **Command sidecars:** adding one is now `sgw recreate`, not Rebuild Container. The service of the
  sidecar `<name>` must be called `sekimore-<name>` in the compose file for `sgw recreate` to start it.
- **Sidecar authors:** the gateway now refuses a `/describe` whose `about` or `help` is not one line of
  at most 120 characters, or holds a control character, a bidi override, `[` or `]`
  (`sidecar_refused`). Fix the text in `sidecar.py`, then `sgw recreate`.
- **GitHub Enterprise Server:** `ci log` follows the job log's redirect only to an https address
  that is public. Actions storage on a private address is refused.

Nothing to do for a project with no command sidecar and no GHES.

## 0.3.0-alpha.4 The Web UI moves into sekimore-relay serve, and the sidecar template is Go (prerelease)

A prerelease of the 0.3 line, installed the same way as 0.3.0-alpha.1 (`--version 0.3.0-alpha.4`).

- **Web UI:** `sekimore-relay serve` now serves it, and always starts; with no git-relay it runs the
  Web UI only. The FastAPI pages `/docs`, `/redoc` and `/openapi.json` are gone. There is no
  per-request access log (debug level only). The "upstream auth" display can lag an unlock by up to
  a second. The Web UI limits connections (128 HTTP, 64 WebSocket). If `serve` exits it is restarted,
  and the store then needs `sgw unlock` again.
- **Sidecar template:** `examples/sidecar-template/` is Go now, with a Dockerfile. A copy of the
  Python template (`sidecar.py`) keeps working; nothing forces a move.
- **`config.yml`:** nothing to change.

Nothing to do for a project that does not use those Web UI pages.

## 0.3.0-alpha.5 The base image is also on Debian 13 (prerelease)

**Nothing changes unless you choose it.** The base image is published on Debian 12 (bookworm) and
Debian 13 (trixie) from this release on:

| Tag | Debian |
|---|---|
| `ghcr.io/amakata/sgw-devcontainer-base:<version>` | 12, as before, on the 0.3 line as on 0.2 |
| `…:<version>-bookworm` | 12: the same image as the plain tag |
| `…:<version>-trixie` | 13 |

`sgw update` keeps the Debian a project is on: `-trixie` moves to the next `-trixie`, the plain tag
stays plain, `-bookworm` stays `-bookworm`. Nothing moves a project to another Debian.

- **To choose Debian 13:** add `-trixie` to the base tag in `.devcontainer/Dockerfile`
  (`FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5-trixie`), then Rebuild Container. A
  new project: `sgw init --debian trixie`. To name Debian 12 explicitly: `-bookworm`
  (`sgw init --debian bookworm`). The suffix is not an edit of the template: `sgw update` still
  updates the Dockerfile in place.
- **What differs on Debian 13**, for what your Dockerfile adds:
  - `dnsutils` is gone; the package is `bind9-dnsutils` (the same `dig` and `nslookup`, which the
    base has on both).
  - Libraries renamed for 64-bit time (`libssl3` is `libssl3t64`, and others), OpenSSL 3.5 (from
    3.0): an `apt-get install` naming a runtime library may need the new name.
  - GCC 14 (from 12) makes old C code's implicit declarations errors: an old language version
    built from source (PHP, Ruby) may not build. Take a newer patch, or stay on Debian 12.
  - The language images (`sgw-lang-*:…-bookworm`) are built on Debian 12. Do not copy them into a
    `-trixie` image; install the language with `mise install --system` instead
    ([docs/languages.md](docs/languages.md)).
  - `iptables` is 1.8.11 (from 1.8.9), the nft backend on both.
- **`config.yml`, the compose files:** nothing to change.
- **The gateway's log followers and `maint` are Rust:** the followers now run in a process of
  their own, `sekimore-relay gateway` (restarted if it exits), and start with the container. The
  proxy follower waits for Squid's `access.log` instead of ending when it is missing.
  `sekimore-relay maint` replaces `python -m src.maint`, which still works as a shim: same
  commands, options, output and exit codes, except that `--help` and the wording of a refusal are
  no longer argparse's. `sgw` uses the Rust entry points when the gateway has them and falls back
  for an older one. Nothing to change in a project; only a script that parses `maint`'s `--help`
  or refusal text needs a look.

## 0.3.0-alpha.6 The gateway image is smaller, and a reload applies more (prerelease)

**Nothing to change in `config.yml`, the compose files or the Dockerfile.**

- **The gateway image has fewer tools.** It no longer has `git`, the Docker engine (the `docker`
  client stays), Debian's `python3`, `less`, `uv`, `pip`, `dig` or `nslookup`. This matters only
  to someone who ran them by hand in `sgw shell`; `getent hosts <name>` answers what `dig` did.
 
- **A reload applies more, and says what it cannot.** It now applies `proxy.direct_egress` and
  `proxy.no_proxy`, `resolve_deny_cidrs` and `resolve_allow_cidrs` (with the domains admitted
  under an address that is denied now withdrawn). A key that needs a restart is named in the
  gateway's log and keeps its old value everywhere. Before, those keys looked applied and were
  not. If you relied on an old value surviving a reload, restart instead.
- **Moving a project to a new version takes both `sgw recreate` and Rebuild Container.** Rebuild
  Container alone leaves the old gateway running (Issue #521 tracks making that visible).
- **A correction to 0.3.0-alpha.5** (and 0.2.79): its changelog said a reload withdraws every
  admission after a switch to `direct_egress: deny`. It did not until this release.
- **Not wired in:** the firewall, the DNS server and Squid's management are also written in Rust
  in this release, held to the Python by a test harness, but the running gateway does not use them.

## 0.3.0-alpha.7 The Rust core is the default (prerelease)

**Nothing to change in `config.yml`, the compose files or the Dockerfile.**

The gateway's core (DNS, the firewall, Squid's management, start-up and reload) now runs in Rust,
inside `sekimore-relay gateway`. Before, it ran in Python (`python -m src.main`). The Rust core is
held to the Python one by a test harness, and both were checked from the same configuration in
containers. It should behave the same way, apart from the differences listed below.

**The Python core stays available for this one version.** To use it, set `SEKIMORE_CORE=python` in
the gateway service's environment in `.devcontainer/docker-compose.yml`, then run `sgw recreate`:

```yaml
  sekimore-gw:
    environment:
      - SEKIMORE_CORE=python
```

Remove the line, or set `rust`, and run `sgw recreate` again to return to the Rust core. Any other
value stops the gateway at start. The variable is read only from the compose file. It is never read
from `config.yml`, which the dev container can write. The next version removes the Python core
and this variable.

**What to look at after upgrading** (`sgw recreate`, then Rebuild Container):

- `sgw verify` passes as before.
- `sgw logs` (or `docker logs` of the gateway) shows `Starting the gateway (Rust core)...`,
  `Security Gateway initialized` and `DNS server started`, and no `Fatal error`.
- Names in `allow_domains` resolve from the dev container, and a connection right after the
  lookup works. A name not allowed does not resolve.
- If you use an upstream proxy: requests through Squid still reach it, and with a sealed credential
  the hold (503 naming `sgw unlock`) lifts after `sgw unlock`.
- A reload: with the reload window open, a saved `config.yml` is applied (`Configuration reloaded
  automatically` in the log). After `sgw reload-freeze`, it is not applied (`Configuration file
  modified but not applied`).
- `sgw recreate` takes a few seconds less: on `docker stop` the Rust core cleans up and exits,
  where the Python core waited for the 10-second timeout.

**What differs from the Python core:**

- **A save is seen however it is written.** The Rust core looks at `config.yml` once a second
  (size, time, inode). The Python core acted only on an in-place write, so a save by rename (most
  editors' atomic save) was not applied. It still applies only while the reload window is open.
- **Two saves within a second** are applied as one, with the last content. The Python core dropped
  the second.
- **`docker stop` cleans up.** The core flushes its rules (the default policies stay DROP, so
  nothing is forwarded during the shutdown) and stops Squid. The Python core was killed without
  cleaning up.
- **The core is restarted if it exits.** A start that fails (for example, when the default deny
  cannot be set) is retried with a growing delay instead of stopping the container. DNS never
  answers before the default deny is in place. If even the default deny cannot be set, the
  container stops, as before. A Squid left by a core that crashed is stopped before the next start.
- The name lookups the core makes itself (the upstream proxy's name, the start-up seeding) use the
  Rust binary's resolver (musl) instead of glibc's. Compose service names and ordinary names
  resolve the same way. If a split-DNS upstream proxy name stops resolving after the upgrade,
  report it.
- **From 0.2.84** (see [0.2.84](#0284-the-squid-template-is-read-from-where-the-template-mounts-it)):
  a project's own Squid template that contains `http_access allow allowed_destinations` is now
  refused at start, with the line named. Remove that line; the generated configuration lifts the
  address deny for an allowed destination by itself.
- **Moving a project to this version takes both `sgw recreate` and Rebuild Container.** Rebuild
  Container alone leaves the old gateway running (Issue #521).

## 0.3.0-alpha.8 The gateway has no Python (prerelease)

**Update `sgw` before you move a project to this version.** Nothing to change in `config.yml`.

The gateway image is built on Debian slim and holds no Python: no interpreter, no `uv`, no Python
packages. The Python core that 0.3.0-alpha.7 kept as a fallback is gone; the Rust core is the
only one.

- **`sgw` first.** An `sgw` older than 0.3.0-alpha.5 runs Python inside the gateway: for the log
  and reload commands (`sgw gw db-stats`, `sgw gw reload-follow` and the others run
  `python -m src.maint`) and to wait for the gateway in `sgw recreate`. Against this gateway those
  commands fail with a message that says to update `sgw`, and `sgw recreate` never sees the
  gateway become ready. An `sgw` from 0.3.0-alpha.5 on works. On a 0.3 prerelease `sgw`, run
  `sgw update --apply`, which moves `sgw` first. A 0.2 `sgw` does not offer a prerelease: from
  0.2.87 it takes one named with `sgw update --apply --to <version>`; an older one needs
  `sgw self-update --version <version>` first ([From 0.2 to 0.3](#from-02-to-03), step 1).
- **`SEKIMORE_CORE=python` no longer works.** If you set it in `.devcontainer/docker-compose.yml`
  for 0.3.0-alpha.7, remove the line before `sgw recreate`: with it, the gateway does not start and
  its log says the Python core was removed. Unset, or `rust`, starts the gateway as before. The
  template's compose file no longer carries the commented line.
- **By hand in `sgw shell`:** `python`, `python3` and `pip` are gone (`python` only prints the
  message above). Use `sekimore-relay maint …` for what `python -m src.maint …` did, and
  `getent hosts <name>` to look a name up.
- The template's `config.sample.yml` says `sgw gw reload-follow` / `sgw gw reload-freeze` where
  it said `python -m src.maint`; `sgw update` refreshes it. Nothing in your `config.yml` changes.
- **From 0.2.85** (see [0.2.85](#0285-pr-merge-checks-the-pull-requests-base-and-head)): this
  version carries it. `pr merge` refuses a pull request whose base is not in `repos[].bases`, or
  whose head is outside `push` or in a fork. If the agent merges such pull requests, add the branch
  to `bases` or set `merge_any_head: true`. An old sidecar beside this gateway cannot answer the
  merge check: `pr merge` is refused with a message until `sgw recreate`.
- **Moving a project to this version takes both `sgw recreate` and Rebuild Container**, as for
  0.3.0-alpha.7.

## 0.3.0-alpha.9 A range over 1,024 addresses is refused (prerelease)

**Only if `allow_ips` or `block_ips` has a range (`a-b`) that covers more than 1,024 addresses.**

The gateway expands a range into single addresses. Up to this version, a range larger than that
was cut short after its 1,025th address, with one line in the log, and the gateway started: a
`block_ips: [10.0.0.0-10.0.255.255]` blocked 1,025 of its 65,536 addresses and let the rest
through. From this version the gateway **does not start** with such a configuration, and a reload
to one is refused (the running rules stay). The log, `sgw config` and `sgw verify` name the entry,
how many addresses it covers and the CIDR to write instead:

```
block_ips
  Value error, IP range too large: 10.0.0.0-10.0.255.255 covers 65536 addresses, more than the 1024 a range may expand to. Write it as a CIDR, which is not expanded: 10.0.0.0/16
```

Before you upgrade, look through `allow_ips` and `block_ips` in `config.yml` for such a range
(an older gateway's `sgw config` does not report it), and replace it with a CIDR, or several; a
CIDR is not expanded and has no cap. After the upgrade, `sgw config` reports any that is left, with
the CIDRs that cover it. A range of 1,024 addresses or fewer is accepted as before.

## 0.3.0-beta.2 The template's Dockerfile keeps the languages of 0.2 (prerelease)

**Only if your `.devcontainer/Dockerfile` was written by a 0.3 template: a project moved to 0.3.0-alpha.2 or later by `sgw update --apply`, or created by `sgw init` on one.** A project that is still on 0.2 is not affected.

The 0.3 template's Dockerfile had fallen behind 0.2.87's. A project moved from 0.2.87 lost its Rust
toolchain (`/opt/rustup`, `/opt/cargo`) the next time the image was built, and the switch that
turns off GitHub attestation checks for Python downloads (`MISE_PYTHON_GITHUB_ATTESTATIONS=false`)
applied to the whole image instead of the one `mise install` command. This release's template is
0.2.87's again, on the 0.3 base: only the `FROM` line differs.

`sgw update --apply` writes it like any template change:

- A Dockerfile you did not edit since `sgw` wrote it is replaced. Rebuild Container, and the
  toolchain is back.
- A Dockerfile you edited is left alone, with the new one beside it as `Dockerfile.sgw-new`. Merge
  it in three ways, against the template of the 0.2 version you came from (see "The move, in
  order" in [From 0.2 to 0.3](#from-02-to-03), step 3), then delete `Dockerfile.sgw-new`. If you
  added Rust yourself after the move, remove your lines when you take the template's.

Then Rebuild Container, and `sgw verify`.

## 0.3.2-beta.7 sgw's files and your own files are apart (prerelease)

**Everyone: read "Also from this version" (the Web UI port, commit signing). The rest only if you edited a file in `.devcontainer/` that sgw writes.** Merging `.sgw-new` by hand is
gone: sgw rewrites its own files on every `sgw update --apply`, and a project's changes live in
files of its own beside them, which sgw never writes ([docs/template.md](docs/template.md#your-own-changes)).

| sgw's (rewritten) | Your change goes in |
|---|---|
| `devcontainer.json` | `devcontainer.local.json` (merged into devcontainer.json by `sgw update --apply`) |
| `docker-compose.yml`, `docker-compose.relay.yml` | `compose.local.yml` (merged by Compose; always there) |
| `Dockerfile` | a build arg in `compose.local.yml` for a language version; otherwise `Dockerfile.local`, starting with `ARG SGW_BASE` / `FROM ${SGW_BASE}`, selected in `compose.local.yml` |
| `scripts/post-create.sh` | `scripts/post-create.local.sh` |
| `config/config.sample.yml`, `.env.sample` | `config/config.yml`, `.env` (as before) |

`.gitignore` and `zsh-config/rc.d/99-splash.zsh` are yours now; sgw no longer writes them.

`sgw update` names each file of sgw's you edited and where its change goes, and `sgw update
--apply` stops with nothing written while there is one. In order:

1. `sgw update --migrate`: what moves where, and each of your files as it would be, read against
   the template your project was given. Read the lines marked ⚠ (the gateway, networking,
   privileges) and what is NOT moved
2. `sgw update --migrate --apply`: writes them and sgw's files they come out of, after `docker
   compose config` says the settings are the same. A key you and sgw both changed is shown with
   the lines that keep yours: add `--take-mine <path>` to have them written. While
   docker-compose.yml stays an edit, the Dockerfile waits and the other files move: run
   `--migrate` again once it moves (not `sgw update --apply --force`, which would drop the
   Dockerfile's change). What it lists as not moved, move by hand (or leave). A difference only
   in the image tags or the Debian is not an edit
3. `sgw update --apply` (`--force` when you moved something by hand): sgw's files are this
   version's, `compose.local.yml` is there, and devcontainer.json lists it
4. Rebuild Container, then `sgw verify`; commit the new files

Settings in `compose.local.yml` (or edits to sgw's compose files) that weaken isolation — any
change to the gateway or sgw's sidecars; for another service, a file of the host's outside the
project, another project's volume, privileges, networks, DNS or ports — are shown before `sgw recreate`, `sgw restart` and `sgw update --apply`
act, and asked about on the host; without a terminal the command stops and prints the
`--approve <hash>` to add. The approval is signed with a key only the host has
(made on first need: in the macOS Keychain on macOS, `~/.config/sgw/approvals.key` on Linux;
on macOS a key file from before is not used, so its approvals are asked once more, and sgw's
record of each project shows as not holding until `sgw update --apply` writes it again) and kept in the gateway's data volume; it is
asked again only when the settings change. `sgw verify` fails on settings not approved, and on a
running container not made from the files as they are now
([docs/template.md](docs/template.md#settings-that-weaken-isolation)). The first time after this
update, a project whose compose files differ from this version's (an older template, a variable
in `.env` the gateway reads, or `"8080:8080"` for the Web UI) is asked once, on each host.
`sgw restart` and `sgw recreate` now stop when `docker compose config` cannot read the project's
files.

Also from this version:

- A file of sgw's that is missing is written again by `sgw update --apply`. If you removed one on
  purpose (`docker-compose.relay.yml`, say), it comes back: undo what it adds in
  `compose.local.yml` instead.
- `devcontainer.local.json` takes only the name, `forwardPorts` (numbers), `portsAttributes`,
  `remoteEnv`, the commands run in dev and the VS Code extensions and settings
  ([docs/template.md](docs/template.md#your-own-changes)). `features` in particular has no place
  there: what a feature installs goes in `Dockerfile.local`.
- `sgw update --apply` shows how devcontainer.json changes with `devcontainer.local.json` and
  asks before it writes it; a script without a terminal adds `--accept-local`. What you confirm
  is kept on the host, so on each host (and clone) it is asked once.
- The Web UI is published on `127.0.0.1` only. If you edited its port in `docker-compose.yml`, write
  `ports: !override ["127.0.0.1:<port>:8080"]` under `sekimore-gw` in `compose.local.yml`; `"<port>:8080"`
  is every interface and `sgw verify` warns. `sgw web` opens 127.0.0.1
- Commits are signed only with the host's key: set `relay.signing_key` in `config.yml`. dev no longer
  generates a key (an old private key in dev is deleted by `sgw-agent setup`). Without `relay.signing_key`
  the agent's commits are unsigned, `sgw check` warns, and a repository that requires signed commits
  refuses the push
- `sgw-agent` in dev comes signed from the gateway (a release build). With a gateway older than this
  version, dev keeps the copy in its image and says so
- `sgw check` and `sgw recreate` name a file of sgw's edited by hand: a Rebuild Container uses it
  as it is.

## 0.3.2-beta.8 The approvals key moves to the macOS Keychain (prerelease)

**Only on macOS.** The approvals key is now in the login Keychain (read and written through
`/usr/bin/security`). An old `~/.config/sgw/approvals.key` is ignored, so everything is approved
once more.

- Run `sgw update --apply` (or `sgw recreate`) and approve what it asks
- Until `sgw update --apply`, the host record shows invalid; this is expected
- `pr comments --last N` and `issue comments --last N` need the gateway of this version; with an older gateway the CLI exits 1

## 0.3.2-beta.9 config.yml is a request, and sgw lives outside the home (prerelease)

**Everyone.** Do these in order on the host:

1. Reinstall `sgw` outside the home with the pinned install script, then remove the old copy if there is one:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.9/install.sh | sh -s -- --version 0.3.2-beta.9
   rm ~/.local/bin/sgw
   ```
   (`rm` only if the file exists)
2. `sgw update --apply --to 0.3.2-beta.9`
3. On a terminal, run `sgw restart` once and approve `config.yml`. The gateway runs only the configuration approved on the host; until then it allows no domain
4. Rebuild Container
5. Jira users: add `Sprint`, `Epic Link` and `Rank` to `read_fields` if you use them in `--jql`. `issue show` no longer prints a raw `customfield_` from `fields`; add the ones you want to `read_fields`

Also from this version:

- A loopback port is no longer asked in the approvals; a set approved with a loopback port line is asked once more
- `sgw` runs `docker` by a fixed path (`SGW_DOCKER`), against `unix://` daemons only (`SGW_DOCKER_HOST`), with `DOCKER_CONFIG=/var/empty` and anonymous pulls
- `sgw update` prints the install command when `sgw` is in a directory of root's; `sgw check` and `sgw verify` warn about a copy in the home and about a shared volume
- Jira `--jql` refuses `text~`, `filter`, app fields and old `--next` tokens

## 0.3.2-beta.10 sgw reserves the project name, and volumes can be adopted (prerelease)

**Everyone.** Do these in order on the host:

1. Reinstall `sgw` with the pinned install script (the command now quotes `--proto '=https'`):
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.10/install.sh | sh -s -- --version 0.3.2-beta.10
   ```
2. `sgw update --apply --to 0.3.2-beta.10`
3. Rebuild Container

Also from this version:

- A project that was renamed in the past can silence the warning about volumes made by another compose project with `sgw volumes adopt`
- `sgw init` reserves the project name in the host's record, and refuses a name whose volumes exist unless `--reuse-volumes`
- Rolling back to an older `sgw` after `sgw volumes adopt` or a reservation: the older `sgw` sees the host's record as unsigned

## 0.3.2-beta.11 sgw runs the plugins from its own compose file (prerelease)

**Everyone.** Do these in order on the host:

1. Reinstall `sgw` with the pinned install script:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.11/install.sh | sh -s -- --version 0.3.2-beta.11
   ```
2. `sgw update --apply --to 0.3.2-beta.11` (it writes the empty `docker-compose.plugins.yml` and adds it to `dockerComposeFile`)
3. Rebuild Container
4. Docker Desktop: narrow File sharing to the project folders (Settings → Resources → File sharing). `sgw verify` warns until the home is out of the list

**A project that runs Jira, Confluence or Redmine by a hand-written service:** follow what `sgw plugin list` prints:

1. `sgw plugin install <plugin>` (for example `sgw plugin install jira`)
2. Change `relay.sidecars.<name>.socket` in `config.yml` to the socket it prints
3. Remove the old service from `docker-compose.relay.yml` or `compose.local.yml`
4. `sgw recreate`, then approve

Also from this version:

- `sgw open` finds VS Code in `/Applications` or the system paths (`SEKIMORE_VSCODE_APP` or `SEKIMORE_VSCODE_CODE` name it by hand); a host without `/bin/bash` cannot run it

## 0.3.2-beta.12 the host record carries a count, and plugins carry their own rules (prerelease)

**Everyone.** Do these in order on the host:

1. Reinstall `sgw` with the pinned install script:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.12/install.sh | sh -s -- --version 0.3.2-beta.12
   ```
2. `sgw update --apply --to 0.3.2-beta.12`
3. Rebuild Container

**A first start is refused for an unrecorded name:** a project that has no recorded name is refused once. Run `sgw init --reuse-volumes` once, then start again.

**A record is refused after rolling back `sgw`:** an `sgw` from before this version does not know the signed count. Run `sgw record reset`.

Also from this version:

- The host's records carry a signed count, mirrored in the macOS login Keychain; a record that was put back, deleted or left unsigned is refused. Linux has no Keychain, so it cannot detect a put-back record
- `sgw init` fails closed when the Keychain cannot be read
- The first start refuses to record `DEVCONTAINER_ID` when another project holds the name, when named volumes exist that this directory did not reserve, when the gateway mounts another project's data volume, or when docker does not answer
- `sgw plugin install jira --as jira-legacy` runs a second instance of one kind; plugin sockets are under `/run/sekimore-plugins/<name>/`

## 0.3.2-beta.13 lists page to the end, and sub-issues (prerelease)

**Everyone.** Do these in order on the host:

1. Reinstall `sgw` with the pinned install script:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.13/install.sh | sh -s -- --version 0.3.2-beta.13
   ```
2. `sgw update --apply --to 0.3.2-beta.13`
3. Rebuild Container

**New CLI flags need the beta.13 gateway:** `--after`, `--all`, `--offset`, `issue sub` and `issue create --parent` are refused with a message by an older gateway. Update and Rebuild before using them.

Also from this version:

- Sub-issue commands need `issue:update` on the parent's repository and on the child's
- Lists in the relay, the Web UI and `sgw audit` have no count caps; `sgw audit --tail N` shows the last N, `--all` everything

## 0.3.2-beta.14 an unknown action in a project-wide sidecar key is refused (prerelease)

Before you upgrade, run `sgw check`. A key in `relay.project.permissions` `allow` or `deny` that names a sidecar's resource with an action its kind does not have (`jira:raed`, `jira:attachments`) is now refused when the configuration loads, with the list of valid actions. Until now it was accepted and denied nothing. `sgw restart` refuses such a request before it is approved. Correct the spelling in `config.yml`.

## 0.3.2 from 0.3.1 or 0.2.x

**Everyone coming from 0.3.1 or 0.2.x.** 0.3.2 is 0.3.2-beta.18 with its final version number; the sections 0.3.2-beta.7 to 0.3.2-beta.14 above hold the details of each change. What they add up to for a project:

- sgw owns the template's files (`docker-compose.yml`, `docker-compose.relay.yml`, `Dockerfile`, `devcontainer.json`, `scripts/post-create.sh`); a project's own changes live in `compose.local.yml`, `Dockerfile.local`, `devcontainer.local.json` and `scripts/post-create.local.sh`
- `config.yml` is a request: approve it once on the host (`sgw restart` on a terminal)
- the host protects itself: `sgw` lives in `/usr/local/bin`, the host's records carry a count, and compose settings that weaken isolation are approved on the host
- plugins (Jira, Confluence, Redmine) run from `docker-compose.plugins.yml`: `sgw plugin install`
- `relay.signing_key.fingerprint` may be a per-person `"{signing_key}"`, set with `sgw var set signing_key`
- the agent's GitHub commands are `sgw-agent github <command>`; the top-level form still works until 0.4.0

In order. A 0.2.x project moves to 0.3 first ([From 0.2 to 0.3](#from-02-to-03): from 0.2.88, `sgw update --apply --to 0.3` installs the 0.3 `sgw`); then:

1. Install the newest `sgw` (0.3.3 or later: from a 0.2.x project, only it reads the project against the 0.2 template it was given) outside your home (`sgw self-update`, or the install line in the [README](README.md)) and check `sgw --version`
2. `sgw update --migrate`: what moves into your own files, and what does not. Read the lines marked ⚠ (the gateway, networking, privileges)
3. `sgw update --migrate --apply`: writes your files (`compose.local.yml` and the others) and takes your changes out of sgw's. A key you and sgw both changed is shown with the lines that keep yours: add `--take-mine <path>` to have them written. Run `--migrate` again while a file stays an edit
4. `sgw update --apply --force`: sgw's files are 0.3.2's, and the pins move (`--force` because you moved your changes by hand or with `--migrate`)
5. `sgw restart` on a terminal: approve `config.yml` and the compose settings; `sgw unlock` if the store is closed
6. Rebuild Container, then `sgw verify`; commit the new files (`git add -A`)

Use `sgw update --notes --since <your version>` to read the sections the move crosses. A 0.3.2-beta.N project needs none of this: `sgw update --apply`, then Rebuild Container.

## 0.3.5 the first start on a new host runs the approved configuration

**Only if a script runs `sgw update --apply` without a terminal.** Typing it yourself changes nothing you do: on a new host the first `y` is now recorded, and `sgw restart` after Reopen in Container is no longer needed.

`sgw update --apply` now checks the approvals even when sgw's files are current, when the gateway's data volume the next start mounts is missing, or `config.yml` asks for something this host has never approved. Without a terminal and without `--approve` / `--approve-config`, it exits 1 with `Approve them with …` where it used to say everything was current. This happens:

- on a new host (`sgw init`, then `sgw update --apply`), and after the data volume was removed, when there is something to approve;
- when the host's record cannot be read (Keychain not answering, a rolled-back record) and `config.yml` asks for something: what the gateway runs is not trusted, so it is asked;
- when `config.yml` asks for something and the volume holds no configuration (an earlier record failed, or nothing was ever approved on this gateway);
- with or without a terminal, when a record meets a data volume of another project: it exits 1 and names the volume.

For a script: pass `--approve` and `--approve-config` after you have read what they approve (`sgw update` shows it), or run it once on a terminal. A project whose `config.yml` is empty (`{}`, `---`, comments only) asks for nothing and is unchanged.

## 0.3.6 Redmine time permissions, Basic auth options and the plugin question

**Only to use what is new, or if a script runs `sgw update --apply` without a terminal.** Nothing in an existing `config.yml` changes meaning.

- **New Redmine permissions `time_read` and `time_log`.** `time_read` allows `time list`, `time show` and `time summary`; `time_log` allows `time log` and `time update`. Neither is implied by any existing permission (`read`, `write` and the rest), nor by each other: a target that should read and log hours names both. Without them, the `time` commands are refused.
- **New credential options `basic_username` / `basic_password`** on `relay.sidecars.<name>.credentials`, for a service behind a reverse proxy that asks HTTP Basic auth. Name both or neither; `sgw login` asks for them. They are sent to that instance's host only. **Jira and Confluence refuse them** when the configuration is loaded: their own credential already uses the `Authorization` header.
- **`sgw update --apply` now asks whether to install the plugins listed in `sgw.toml`** on this host, the same as `sgw plugin install`. Answer yes and restart and verify approve the same set; answer no, or run without a terminal, and nothing is installed (the install commands are printed). A script that passed an `--approve` hash computed before this change must read `sgw update` again: a yes changes the set to approve.
