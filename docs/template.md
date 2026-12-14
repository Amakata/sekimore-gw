# The project template

*[日本語版](template.ja.md)*

The files `sgw init` writes: a dev container built on `sgw-devcontainer-base`,
behind `sekimore-gw`. They live in
[relay/templates/devcontainer/](../relay/templates/devcontainer/), the readable copy; `sgw`
carries the same files, byte for byte. Do not copy them by hand.

## Files

sgw's files are written by `sgw init` and rewritten by every `sgw update --apply`: do not edit
them. The project's own files are written once, when they are missing, and never again (#741).

```
<your project>/
├── sgw.toml                        # the project's version ([sekimore] version) and sgw's record of its files (docs/versions.md)
└── .devcontainer/
    ├── devcontainer.json           # sgw's: generated from its template and devcontainer.local.json; turns off the host credentials VS Code would hand dev (#392)
    ├── docker-compose.yml          # sgw's: two services, dev and sekimore-gw; SGW_BASE, the base image a Dockerfile.local builds on
    ├── docker-compose.relay.yml    # sgw's: the overlay for sekimore-relay (the agent socket mount, the key volume)
    ├── docker-compose.plugins.yml  # sgw's: the plugins' services, from sgw.toml [plugins] (`sgw plugin install`, #743; services: {} when none)
    ├── compose.local.yml           # yours: compose settings merged over sgw's files (always there, comments only at first)
    ├── Dockerfile                  # sgw's: FROM sgw-devcontainer-base, sgw-install-ai (Claude Code, Codex, skills), languages read-only in /opt/mise
    ├── Dockerfile.local            # yours, optional: your own image, selected in compose.local.yml
    ├── devcontainer.local.json     # yours, optional: merged into devcontainer.json
    ├── .env.sample                 # sgw's: sgw init copies it to .env
    ├── .env                        # yours: DEVCONTAINER_ID, the project's name, which sgw init sets (below)
    ├── .gitignore                  # yours
    ├── config/
    │   ├── config.sample.yml       # sgw's: every key there is, with its default
    │   ├── config.yml              # yours: sgw init copies it from the sample, with the project's name
    │   └── squid/
    │       └── squid.conf.template # sgw's
    ├── scripts/
    │   ├── post-create.sh          # sgw's: unpacks zsh rc.d, detects agent forwarding (and stops with an ERROR)
    │   └── post-create.local.sh    # yours, optional: run at the end of post-create.sh
    └── zsh-config/
        └── rc.d/                   # yours: the project's own zsh configuration
```

The project's name (#776) is `DEVCONTAINER_ID` in `.env`. Its volumes are named by it (`gateway-data-<name>`,
`sekimore-signing-<name>` and the rest), so two projects with the same name on one host share the
gateway's data. `sgw init` sets it from the directory's name, made into what a volume name may end in
(`My Project.v2` → `my-project.v2`; a name with nothing of that left gets `project-<hash of the path>`),
or from `--name`. It refuses a name another project on this host has (recorded for another
directory, or a `gateway-data-<name>` made by another compose project). `sgw init` records the name
it writes for its directory in the host's record (#807), so a second directory of the same name is
refused before either project has started. A project whose directory is gone holds its name only
if it was started and its volumes are still on the host. Volumes named after the name refuse it
too, whatever the records say; init names them and the `docker volume rm` that frees the name.
`sgw init --reuse-volumes` takes them over instead (asked on a terminal; elsewhere add `--yes`), and
the host then records the name as the project's, as at a first start. Docker must be running for
`sgw init` to write a new `.env`: without an answer about the volumes, init writes nothing. So
must the Keychain, when the host's key is there: a key that cannot be read cannot check the other
projects' records, and init writes nothing (#811). It
writes the same name as `relay.project.name` in `config.yml`. A project made before
keeps its name: `init --force` keeps `.env`, and `update` never writes it. Change the name, if at all,
before the first start: the host records the one sgw's files were first read with (below), and
a later change shows as a change to the gateway's volumes. To change it, remove `.env` and run
`sgw init --force --name NAME`, which holds the new name for the directory. The first start
records `.env`'s name only when no other project on this host holds it and, unless it is the
name `sgw init` held for this directory, no volumes named after it are on the host (#812): a name
edited into `.env` by hand is refused once compose has made its volumes, as it cannot be told
from another project's. Nor is a name other than the one whose `gateway-data-` volume the running
gateway mounts. Refused, nothing is recorded and sgw says why; a stack already running on another
project's volumes is stopped with `sgw down` before `.env` is fixed and `sgw recreate` run.
`sgw init --reuse-volumes` over the kept `.env` takes those volumes over and records the name
(asked as above); with none of them on the host, it holds the name for the directory. `sgw verify` and `sgw check` warn when
a volume of the gateway's or dev's was made by another compose project, a volume shared on purpose
(`external: true` in compose.local.yml) included, in one warning. After the project's directory was
renamed, its volumes carry the old compose project: `sgw volumes adopt` records on this host that
they are this project's (in the host's signed record, out of dev's reach), and the warning stays away
until a volume's label changes or another compose project's containers mount it. A project this host has started keeps the name it
recorded: `sgw init` over it with a new `.env` writes that name, not a derived one or `--name`.
With no `DEVCONTAINER_ID` in `.env`, compose stops rather than name the volumes `gateway-data-`.


## Your own changes

Each goes in a file of the project's, beside sgw's; commit them.

- **Compose** (services, mounts, environment, ports, the gateway's settings too): `compose.local.yml`.
  devcontainer.json lists it last in `dockerComposeFile`, so Compose merges it over sgw's files:
  a map key replaces theirs, a list is added to theirs, `!override` replaces a list and `!reset`
  removes a key (Compose 2.24 or later). Keep the file even when it holds nothing: Dev Containers
  stops on a listed file that is missing (`sgw check` says so, `sgw update --apply` writes it).
  A service of your own goes on `internal-net`, like dev: one without `networks` lands on the
  `default` network, which reaches out without the gateway.

  ```yaml
  services:
    dev:
      environment:
        - EXAMPLE_SETTING=1
    sekimore-gw:
      ports: !override
        - "127.0.0.1:8090:8080"
  ```

- **A language version**: the Dockerfile's `ARG`s are build args, set in `compose.local.yml`:

  ```yaml
  services:
    dev:
      build:
        args:
          PYTHON_VERSION: "3.12.8"
  ```

- **The image** (PHP, packages, a language image): copy `Dockerfile` to `Dockerfile.local`, put
  `ARG SGW_BASE` and `FROM ${SGW_BASE}` in place of its `FROM` line (docker-compose.yml passes
  the base of the project's version), keep the `sgw-install-ai` lines, and select it:

  ```yaml
  services:
    dev:
      build:
        dockerfile: Dockerfile.local
  ```

  sgw never writes `Dockerfile.local`. `sgw update` names a newer tag of a language image it
  copies from, for you to change.
- **devcontainer.json** (the name, extensions, settings): `devcontainer.local.json`, the same
  keys. `sgw update --apply` writes devcontainer.json from the template and this file: objects
  merged key by key, lists added to, your value wins. Comments and trailing commas are allowed.
  The file is in the workspace, which dev can write, and VS Code on the host reads devcontainer.json,
  so only these can be set there:
  - `name`, `forwardPorts` (port numbers; `"service:port"` is refused), `portsAttributes`,
    `otherPortsAttributes`, `remoteEnv`
  - the commands run in dev: `onCreateCommand`, `updateContentCommand`, `postCreateCommand`,
    `postAttachCommand`
  - `customizations.vscode.extensions` and `customizations.vscode.settings`, except
    `dev.containers.*` and `remote.*` (read on the host) and the two Git ones of the four
    credential settings (#392), in the dotted or the nested form

  Anything else is sgw's, and so is the container: `features` (a feature can add privileges and
  mounts), `mounts`, `runArgs`, `containerEnv`, `containerUser` and the like go in
  `compose.local.yml` or `Dockerfile.local`. A string that names the host's environment or paths
  (`${localEnv:…}`, `${env:…}`, `${localWorkspaceFolder}`) is refused anywhere. sgw stops and
  names what is set. After editing it: `sgw update`, which shows how devcontainer.json changes,
  then `sgw update --apply`, which asks before it writes (with no terminal, it stops:
  `--accept-local` says yes), then Rebuild Container (`sgw check` says when devcontainer.json is
  behind it).

  ```jsonc
  {
    "name": "example | Dev",
    "customizations": { "vscode": { "extensions": ["rust-lang.rust-analyzer"] } }
  }
  ```

- **Steps after the container is created**: `scripts/post-create.local.sh`, run at the end of
  post-create.sh (with its own interpreter when it is executable, else with `sh`).

## Settings that weaken isolation

`compose.local.yml` may change anything, the gateway included. What it changes that weakens
isolation is shown, and asked about on this host, before `sgw recreate`, `sgw restart` and
`sgw update --apply` act:

- the gateway (`sekimore-gw`) and sgw's other services but dev (`sekimore-github`, say): any
  setting that is not as in sgw's own files, added or removed. The gateway's port published on
  the loopback (`127.0.0.1` or `::1`) with another host port, `127.0.0.1:8090:8080` say, is not
  asked about, nor is a range of host ports or none there; on `0.0.0.0`, a LAN address or no
  address, or with another target, protocol or mode, it is
- dev and every other service:
  - a file of the host's, outside the project's root (links resolved): a bind, a volume on a
    device, an `env_file`, the file of a `secrets` / `configs` entry or a host environment
    variable it reads, a build's context, extra context or Dockerfile. A bind into the project
    that a link takes out of it counts even when sgw's files have it
  - a volume that is not the project's own: one with a `name`, `external`, or on a driver
    (another project's gateway data or Claude login, say)
  - any setting but the plain ones (image, command, entrypoint, environment, user, working
    directory, labels, restart, healthcheck, `depends_on`, resource limits and the like):
    `privileged`, capabilities, devices, `gpus`, `pid`, `network_mode`, `security_opt`, DNS and
    `extra_hosts`, ports, `logging`, `deploy`, `provider` (a program run on the host),
    `use_api_socket`, `post_start` / `pre_stop`, `pull_policy`, and any key Compose adds later;
    a removed one counts too. Of a build: anything but its context, Dockerfile, args, target, labels, tags and
    platforms
  - its networks (an alias or a fixed address included)
  - an `image` or a build tag by the name of one of sgw's images (anything under
    `ghcr.io/amakata/`): built here, it is what the gateway would start from
  - the gateway's volumes
- the networks' definitions
- a variable of the host's environment the project's files put in (`${NAME}`, or a bare `NAME`
  in `environment` or a build's `args`), beyond the ones sgw's files use: one set on the host
  wins over `.env`. Its value is shown and recorded only as `(hidden <tag>)`, wherever it lands
- a service of your own that is only on `internal-net`, as it is, with none of the above (a
  database, say) is not asked about

They are compared with sgw's own files at the project's pins (`docker compose config` of both),
so an edit to sgw's files counts the same. `recreate` and `restart` take sgw's files as sgw
wrote them here: the template, of this version or of a 0.3 release this sgw carries, whose sha
at the pins the files have now is the one this host's record holds. What sgw changed since is
then not the project's. Without such a record (a project no sgw of 0.3.2 or later wrote on this
host, or pins moved since) they take this version's and say so. `update --apply` takes this
version's, which it is about to write.
Every profile is read, and the files each running
container was made with too (a Rebuild Container with a file added in devcontainer.json), but
not the overlays Dev Containers writes outside the project (`docker-compose.devcontainer.build-*`
and `…containerFeatures-*`): what they add comes from devcontainer.json, which sgw checks against
what it wrote, and their paths change at every Rebuild. sgw's files are read with no variable of the project's
`.env` but `DEVCONTAINER_ID`, and that one as this host first saw it: a variable `.env` sets for
the gateway (`SEKIMORE_AGENT_SOCK`, say) is a difference, asked once. One line a setting, what
goes (`-`) above what comes (`+`), control characters shown as `\u{1b}`:

```
Compose settings that weaken isolation, against sgw's own files (3f2a9c1b7d04):
  - sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"tcp","published":"8080","target":8080}
  + sekimore-gw ports {"mode":"ingress","protocol":"tcp","published":"8080","target":8080}
Approve these settings for example? [y/N]
```

- The approval is signed with a key only this host has, made the first time it is needed and
  mounted nowhere. It is kept in the gateway's data volume and in the audit log (who approved,
  the settings, the hash), and asked again only when the settings change. Where the key is:
  - macOS: the login Keychain (named on every call, not found through the search list), item
    `sekimore-gw-approvals` / `approvals-key`, written and read with `/usr/bin/security`, the
    tool `sgw unlock` reads the passphrase with. Only that Apple-signed binary is trusted with
    the item, so a new build of sgw is not asked about. A key is made there the first time it is needed. A
    `~/.config/sgw/approvals.key` is never used, as dev could have put it there: sgw says so
    once a run, and it may be deleted. Approvals made with a key file before this version do
    not hold: they are asked once more. When the Keychain does not answer (locked, or an SSH
    session that cannot ask), the command stops and says so; the key is never put in a file
    instead
  - Linux: `~/.config/sgw/approvals.key` (`$XDG_CONFIG_HOME/sgw/` when set), mode 0600
- A row in the gateway's database without this host's signature for this project is no
  approval: dev can reach that database, and can work out the hash, but not the signature
- Without a terminal the command stops and names the step: the same command with
  `--approve <hash>` (24 hex digits, or the whole hash; the 12 shown in the heading are not
  enough). `sgw update --yes` does not approve
- `sgw verify` fails on settings not approved, warns on approved ones, and fails when a
  running container was not made from the compose files as they are now (a Rebuild Container
  with other files, say)
- Nothing beyond sgw's own files: nothing is shown or asked
- sgw reads the approvals with a container of its own on the data volume sgw's files give the
  gateway, never from the running gateway, and only while the running gateway's `/data` is that
  volume. One that cannot be read is no approval

sgw also keeps (signed with the key, in files under `~/.config/sgw/projects/` on macOS too)
what it wrote for each project and the `devcontainer.local.json` you confirmed. `sgw update` shows a change against that, not against
devcontainer.json on disk, so files written in dev to agree with each other are still shown and
asked about; `sgw check` and `sgw recreate` say when they are not as confirmed or written on this
host, and when there is no record (or one this host's key did not sign). On another host (or
another clone) the first `sgw update --apply` asks once.

The record counts its saves (#818). On macOS the newest count is also kept in the login Keychain
(item `sekimore-gw-records`, one per project, with the head of the record's signature). dev
cannot write that item while Docker Desktop's File sharing leaves your home out; with `/Users`
shared it can replace the keychain files (#814, below). A record with a lower count (an older
copy put back), another record of the same count, or no record where the Keychain says sgw saved
one, is not believed: `check`, `verify`, `recreate`, `init`, `update --apply` and the `plugin` commands stop
and say so. To start the record over, run on the host:

```
sgw record reset
```

It writes an empty record counted above every copy from before, so none of them is believed
afterwards. It keeps only the project's name, from a record there that sgw signed for it.
Going back to an sgw from before #818 is the same case: that sgw cannot check the record and
writes it again without a count, and this sgw then refuses it. Run `sgw record reset` after
coming back. Confirm the project again: `sgw update --apply`, then `sgw plugin install` and
`sgw volumes adopt` for what the record had. On Linux there is no count: the key is a file beside
the records, so whatever can put a record back can sign one.

After `recreate` and `restart` act, sgw checks again, and checks that what runs was made from
the files as they are (files changed while `up` read them, and put back, fail the command), and
that the gateway and the sidecars run images their registry gave (one built or tagged on this
host fails it). `sgw verify` checks the same. Before acting, the tags sgw's services run must be
their registry's too: one that is not is pulled, and nothing is done when the pull does not put
it back.
Docker is run from `/`, never from the project. The approvals are read with sgw's gateway image
by its registry's digest (`--pull never`): one built or tagged on this host is pulled once and
never run as it is.

To withdraw every approval of this host, delete the key: no row holds without it, and the
next `recreate` asks again.

```
security delete-generic-password -s sekimore-gw-approvals -a approvals-key   # macOS
rm -f ~/.config/sgw/approvals.key                                            # Linux
```

Not covered:

- a change only to a top-level setting a running container's config hash does not take in (a
  network or volume definition) is not seen by `sgw verify`'s drift check, only by the next
  `recreate`
- an approval deleted on the host's side can be put back by dev from the audit log or an old
  copy of the database (it is still signed for the same settings)
- a Rebuild Container (which does not go through sgw) with a devcontainer.json or compose file
  that binds `~/.config/sgw` hands dev the key on Linux, and the records on both. sgw warns on a
  devcontainer.json not as it wrote it (`sgw check`)

### dev runs privileged

dev runs `privileged` (Docker in Docker). A privileged container is root on the Docker host,
so dev can reach the host's files whatever the compose files say:

- Docker Desktop (macOS): dev is root in Docker Desktop's VM, which holds the daemon and the
  `/Users` share. dev can mount that share (`mount -t virtiofs virtiofs0`) and read your whole
  home: `~/.ssh`, `~/.config`, shell rc files, and anything else under `/Users`. Reading was
  tried from a dev (#800); writing was not, and is expected to work as well
- Docker Engine (Linux): dev is root on the host. The host's block devices are in dev, so it
  can read and write any file on the host's disks: `~/.config/sgw/approvals.key`, the records,
  and the store's sealed passphrase under `/etc/sekimore` with the systemd-creds host key on
  the same disk. A file it writes that the host runs later reaches the rest, the operator's ssh-agent (the
  signing key) included. Reading was tried on a Linux VM (#873)

The difference is where root is. On a Mac, dev is root in Docker Desktop's VM and reaches only
what File sharing lists; on Linux, dev is root on the host itself. So on Docker Engine the
host-side protections (the store's passphrase, the approvals, sgw's records, the signing key)
hold only against a dev that does not attack the host. Run only a dev you trust on a Linux host;
the fix is tracked in #768. `sgw check` and `sgw verify` warn there while dev
runs privileged (read off every dev container, an exited one too; off the compose only when there is none); on Docker
Desktop they say nothing new.

What the Keychain protects on macOS: the approvals key is not a file, so dev cannot read it
from the `/Users` share, and cannot sign an approval or a record with it.

What it does not protect:

- dev can write your home: a file the host runs later (`~/.zshrc`, a directory on `PATH`) runs
  as you, and anything running as you can read the key with `security` without being asked
- the records under `~/.config/sgw/projects/` stay files: dev can delete them, or put back an
  older one sgw signed. sgw refuses such a record (the count in the Keychain, #818), so dev can
  stop sgw until `sgw record reset`, but not make it believe an older record. A record from
  before #818 is still believed until sgw first saves it
- dev can write `~/Library/Keychains`: the key there is encrypted, but dev can delete or
  replace the keychain files. A copy of the whole keychain file from before holds older
  counts too (#818): whether macOS takes a keychain file replaced while it is open is not tested
- Linux has no Keychain here: the key is a file dev can read, so the approvals do not hold
  against a dev that is already hostile

### Narrow Docker Desktop's File sharing

What dev can mount is what Docker Desktop shares: Settings → Resources → File sharing. The
default list has `/Users`, so dev reaches your whole home (#814). Narrow it:

1. Remove `/Users` (and any other entry that is your home or above it)
2. Add the folders your projects are in, for example `~/src`: a project outside them cannot mount its workspace
3. `/private`, `/tmp` and `/var/folders` may stay: they are not your home, and the dev container
   build writes a Dockerfile under `$TMPDIR` (`/var/folders`)
4. Apply & restart

- The setting is Docker Desktop's, for every container on this Mac, not only sgw's
- dev still reaches the shared project folders, and with them each project's `.devcontainer`
- Whatever stays shared is dev's to write: sgw judges every listed folder, and `/Volumes`, `/tmp` and
  `/var/folders` whatever the list says, as such, and runs no program from there
- `sgw check` and `sgw verify` warn while the list holds your home, is empty, or cannot be read. They read it from Docker
  Desktop's settings file (`~/Library/Group Containers/group.com.docker/settings-store.json`), which
  is in your home: dev can rewrite that file, so a pass there is a hint, not proof. Check the list
  in Docker Desktop itself

### sgw lives outside your home

What sgw checks on the host (approvals, the approved configuration, the Keychain, which docker
it runs) holds only while sgw itself, its configuration and state, and your shell's startup
files are out of dev's reach. On Docker Desktop they are not all out of reach (#800). What
keeps them out is narrowing File sharing ([above](#narrow-docker-desktops-file-sharing),
#814); the rest of this section only limits the damage while the home is shared:

| | Out of dev's reach | In dev's reach |
|---|---|---|
| sgw | `/usr/local/bin/sgw` from install.sh (root's) | an `sgw` in `~/.local/bin` (before 0.3.2-beta.9) |
| keys | the Keychain items (approvals key, store passphrases) | `~/.ssh`, `~/.config/sgw` (records; the key file on Linux) |
| what your shell runs | | `~/.zshrc`, `~/.bashrc`, `~/.profile`, directories of the home on `PATH` |
| what runs as you at login | | `~/Library/LaunchAgents` |
| VS Code | the app in `/Applications` | `~/.vscode/extensions`, its user settings (`~/Library/Application Support/Code/User/settings.json`) |

- install.sh puts sgw in `/usr/local/bin` with sudo, or in `/opt/sgw/bin` where `/usr/local/bin`
  is yours (Homebrew on an Intel Mac). Run it with `curl -q` (no `~/.curlrc`, which dev can
  write) and name the release, as the README does. For an sgw in a directory you can't write,
  `sgw self-update` and `sgw update --apply` do not ask for sudo: they name the install script
  and stop. One you can write is replaced where it is
- `sgw check` and `sgw verify` warn when the sgw running, or a directory above it, is in your
  home, in what Docker Desktop shares, or writable by you; and when docker named in
  `SGW_DOCKER` is where dev can write
- A file in your home that your shell reads can still change which `sgw` runs (`PATH`, an
  alias, a function). Once your rc files are rewritten, the root-owned sgw and the Keychain
  items are not protected either: what runs as you reads the Keychain items through
  `/usr/bin/security` without being asked. Run `/usr/local/bin/sgw` by its path when it
  matters, and read your rc files after a dev you do not trust has run
- sgw runs the programs it needs on the host by their system paths, never from `PATH` (#799):
  docker (#790), `/bin/bash` and the system's tools for `sgw open`, `open` / `xdg-open` for
  `sgw web`, `ssh-add` and `pgrep` for `sgw verify`. VS Code is the app in `/Applications` on
  macOS (its `code` CLI is inside it), `/usr/bin/code` or the like on Linux; one in your home is
  refused unless you name it on the host with `SEKIMORE_VSCODE_APP` (macOS) or
  `SEKIMORE_VSCODE_CODE` (Linux)
- What sgw does not run: VS Code's Dev Containers extension builds and starts the dev container
  with a `docker` and `docker compose` of its own, found on VS Code's `PATH` (or its
  `dev.containers.dockerPath` setting), with your `~/.docker` configuration: CLI plugins
  (`~/.docker/cli-plugins`, `cliPluginsExtraDirs`), credential helpers and the current context.
  All of that is in your home, where dev can write it, and out of sgw's control. After a dev you
  do not trust has run, check `~/.docker/config.json`, `~/.docker/cli-plugins` and the
  directories of your home on `PATH` before the next Rebuild Container
- On Linux a privileged dev is root on the host: nothing on the host is out of its reach

The gateway's Web UI shows them read only, in its Approvals tab: per project, the settings sgw last
saw against its own files, each recorded approval (when, by whom, its lines) and whether it is still
in the compose, no longer in it, or changed and waiting for approval on this host. Approving stays a
step of sgw on the host: dev reaches the Web UI, and dev can write the rows it reads, so the page
calls them recorded, and only sgw checks their signature.

## config.yml is a request

dev can write `config.yml`: it is in the workspace. From 0.3.2-beta.9 the gateway does not run it. It runs the configuration approved on this host, kept in its database (the data volume, beside the compose approvals) (#793).

- `sgw recreate`, `sgw restart` and `sgw update --apply` show what `config.yml` changes, per key, and ask:

  ```
  config.yml changes the configuration the gateway runs (55b4d15e74b1):
    + allow_domains: "b.example.com"
    ~ reload: "30m" -> "auto"
    ~ proxy.upstream_proxy_password: (hidden 2c1ffe3bf511) -> (hidden 6a9f1cfdaa92)
  Run this configuration for proj? [y/N]
  ```

  - A value is hidden only when its own key is a secret: `upstream_proxy_username`, `upstream_proxy_password`, `password`, `passwd`, `passphrase`, `secret`, `token`, `api_token`, or a key ending in `_password` or `_secret`. It is shown as a tag of the host's key. Keys such as `signing_key` or `token_ttl` are shown as they are.
  - A comment or a layout change is not asked about.
  - Each key is read as both of the gateway's YAML readers read it, so a value they read differently (`on`) shows as each reads it.
- With no terminal, the command refuses and prints how to approve, with the first 24 hex digits of the file's sha256:

  ```bash
  sgw restart --approve-config <sha24>
  ```

- What is recorded is the file as it was shown. Its signature, made with the host's key, is bound to the project, the version and the text.
  - The host's record keeps the version approved last.
  - Then the gateway restarts to run it. It restarts even with `--sidecars` alone.
- A file either of the gateway's readers would refuse cannot be approved.
- First start: the gateway has no approved configuration yet.
  - It allows no domain and runs no relay. Its log and the Web UI say so.
  - Once it has started, `sgw restart` shows the whole of `config.yml` and asks once.
  - The same happens on another host, or on a clone this host's key did not approve.
- With a configuration this host did not approve, a run without a terminal, or a declined one, says the gateway runs a configuration not approved on this host and exits 1.
- Once a configuration is approved, a broken or declined `config.yml` does not stop `sgw restart` / `recreate`: the gateway goes on with the approved one, and sgw says so. `update --apply` stops.
- `sgw verify` checks what the gateway runs (its version and its text's sha256) against the versions approved here: anything else fails.
- A configuration the host did not approve as the newest is asked about in full again. This covers a row written by anything but sgw, and an older approved version put back.
- A Rebuild Container that bypasses sgw does not apply a changed `config.yml`.
  - A `compose.local.yml` that mounts the gateway's data volume elsewhere could write the database. That is a compose setting that weakens isolation (above): it is asked about, and `sgw verify` fails. It is found, not prevented.
- `reload:` and `sgw gw reload-follow` / `reload-freeze` no longer apply a save: a save of `config.yml` applies nothing. They are kept for now and will be removed in 0.4.
- `sgw verify` (item `config_approval`):
  - fails when the gateway runs nothing approved on this host
  - warns when `config.yml` has changes waiting, or an approved version is not running yet
- `sgw check` shows the version running and the changes waiting, then checks `config.yml` as the request.
- The Web UI's Approvals tab shows the version running, the versions recorded and what `config.yml` would change, read only.
- A gateway image from before 0.3.2-beta.9 reads `config.yml` as before, and sgw says so.
- Only `config.yml` is approved this way. The Squid template under `config/squid/` is still read from the workspace: it is one of sgw's own files (#741), outside this approval.

## Worth knowing

- VS Code must start without `SSH_AUTH_SOCK`, which is what `sgw open` does. Opened the usual way, post-create stops with an ERROR
- devcontainer.json turns off what the Dev Containers extension would otherwise hand dev from the host: a Docker credential helper (the host's registry logins), a Git credential helper, and Git answers from VS Code's GitHub sign-in. Keep those four settings; `sgw verify` warns when dev can reach a helper
- The gateway's Web UI is published on the host's loopback only (`127.0.0.1:8080:8080`): it answers without authentication. Another host port: `ports: !override ["127.0.0.1:8090:8080"]` under `sekimore-gw` in `compose.local.yml`, then `sgw recreate`; `sgw web` opens whichever port is published. `sgw verify` warns when it is published on any other address (`"8080:8080"` is every interface, the LAN too). dev reaches it over the gateway's network as before. On a Linux host, Docker Engine before 28.0 lets a machine on the same network segment reach a loopback-published port: use 28.0 or later
- What it cannot turn off: `BROWSER` and the `code` command open a URL in the host's browser, which does not go through the gateway. The browser shows it; nothing reads the reply back into dev
- The secret store is locked after every recreate. Locked, the relay cannot use the GitHub API; git over SSH still works
- After adding or changing an upstream in `config.yml`: `sgw restart`, then `sgw refresh`
- `sgw restart` and `sgw recreate` act on the gateway, then every sidecar service: one on the gateway's image with a `restart:` policy, or one with the sidecars' socket volume. Each container is named; one not running a few seconds later, not recreated, or crash-looping is named on stderr and the exit status is 1. `--gateway` or `--sidecars` for one side. A change to a target's `allow` / `deny` or another relay setting is read by the gateway: `sgw restart` (or `recreate`), not `sgw restart --sidecars`. `--gateway` leaves a stopped sidecar (`sekimore-github` included) stopped: `sgw recreate --sidecars` starts it
- A command sidecar `<name>` (`relay.sidecars.<name>`) is the compose service `sekimore-<name>`; `sgw recreate` recreates it with the gateway (what it keeps in memory is lost). Experimental in 0.3.0: its protocol may change in 0.3.x, so it is updated with the gateway. See [docs/sidecar-protocol.md](sidecar-protocol.md#configuration)
- Commits in dev are signed only with the operator's key on the host (`relay.signing_key`, `ssh-add` on the host); without it they are not signed, and dev never generates a key of its own
- When the project ends: `sgw revoke-project`
- The base's Debian is the tag on the `FROM` line (#507): the plain `<version>` and `<version>-bookworm` are Debian 12, `<version>-trixie` is Debian 13. `sgw init --debian trixie` writes `-trixie`; to move a project, add the suffix to the `FROM` line by hand, run `sgw update --apply` (it puts the same Debian on `SGW_BASE`) and Rebuild Container. What differs between the two: [UPGRADING.md](../UPGRADING.md#030-alpha5-the-base-image-is-also-on-debian-13-prerelease)
- The relay's usage guide reaches the agent on its own: `sgw-agent setup` installs it at every start as the Claude Code skill `~/.claude/skills/sgw-agent/SKILL.md` and into `~/.codex/AGENTS.md`. Nothing about the relay belongs in the project's `CLAUDE.md` / `AGENTS.md`; the skill is overwritten at every start, so do not edit it. For another agent tool, put the output of `sgw-agent guide` where that tool reads its instructions

## Keeping up to date

`sgw.toml` holds the project's version, which every image tag follows ([versions.md](versions.md)),
and sgw's record of what it wrote (the sha of each of its files, and of the
`devcontainer.local.json` devcontainer.json was generated from).

```bash
sgw update            # what is newer, which files change, what UPGRADING asks. Changes nothing
sgw update --apply    # move to it
```

`sgw update --apply`:

1. raises the gateway's `image:` tag and the base's tags to the newest release of the project's
   line (`X.Y`, read off those tags), installing that release's `sgw` first when it is not the one
   running, the base on the Debian its `FROM` names: `-trixie` stays `-trixie`, the plain tag
   stays plain. A newer line is only offered: `sgw update --to X.Y` moves there, after its UPGRADING
2. rewrites sgw's files with this version's, and writes `compose.local.yml` when it is missing. It
   never writes the project's own files. A file of sgw's that you edited stops it before anything
   is written: it names the file and where its change goes (the list above). `sgw update
   --migrate` shows what it would move there, and `sgw update --migrate --apply` moves it (below);
   or move it by hand, then `sgw update --apply --force`, which overwrites them. A file that
   differs only in its tags or its Debian is not an edit
3. recreates the gateway, after asking
4. unlocks the store when the passphrase is stored
5. lists what only the operator can do: Rebuild Container, the [UPGRADING.md](../UPGRADING.md) sections crossed (`sgw update --notes --since <the version it moved from>`), a commit

### Moving your edits: `sgw update --migrate`

Once, for a project whose files of sgw's were edited before #741. It compares each compose file
with the template the project was given (the release `sgw.toml` records, when the sha recorded
for the file is that release's; sgw carries the 0.3 releases' compose files), the tags and the
Debian aside, and shows what goes where, and a line for each project file it writes. Nothing is
written without `--apply`.

```bash
sgw update --migrate            # what moves, and a line for each file
sgw update --migrate --show     # the same, and the files in full
sgw update --migrate --apply    # write them; then sgw update --apply, Rebuild Container, commit
sgw update --migrate --take-mine services.sekimore-gw.ports   # a key you and sgw both changed: keep yours
```

- compose: what you added or changed goes to `compose.local.yml`; a list you changed otherwise
  than by adding is replaced whole there (`!override`), a key you removed is removed again
  (`!reset`). A service's `environment`, `labels` and `annotations` go variable by variable,
  never as `!override` or `!reset` (the relay file adds to dev's): a variable you added or
  changed is written, one you removed (or the whole key) is listed and not moved (it comes back
  with sgw's file; `compose.local.yml` cannot remove one entry of sgw's list), and one of sgw's
  own (`SEKIMORE_*`) that this version's file no longer has goes with sgw's file. A
  service's `volumes` go mount by mount, by target as Compose merges them (#878): a mount you
  added or changed is written as a plain entry (never `volumes: !override`, which would drop
  the relay file's), and one you removed is listed and not moved (it comes back with sgw's
  file, with its volume). An
  existing `compose.local.yml` keeps its own; one of these written there with a tag
  (`!override`) stops `--apply`. ⚠ marks the gateway, networking and privileges. What sgw changed since your
  template is not yours and is not moved; a change you made as sgw did is listed as this version's. A key you and sgw both changed is listed with the lines
  of `compose.local.yml` that keep yours, and that file is not moved; `--take-mine <path>` (the
  path as listed, repeated for more) writes those lines and moves the file. The gateway's port
  moved within this host's loopback, on both sides, is not marked ⚠ (#785). Without a record
  that matches, nothing of the file is moved
- `--apply` first runs `docker compose config` on your files and on the template you were given
  under the new `compose.local.yml`, and writes nothing unless the settings are the same (the
  Dockerfile dev is built from aside, when it moves, and what is listed as not moved). It then writes your files, and sgw's files
  it moved out of as this version has them at the project's tags (after checking they load): a
  Rebuild before the next `sgw update --apply` builds what was compared
- devcontainer.json: additions and changes go to `devcontainer.local.json`; a removal, or a
  setting that file cannot take, is listed and not moved
- a compose file of your own that you added to `dockerComposeFile` is listed and not moved.
  `sgw update --apply --force` writes devcontainer.json without it, so its services are gone from
  the stack: move them into `compose.local.yml` first
- Dockerfile: the whole file goes to `Dockerfile.local` on `FROM ${SGW_BASE}`, selected in
  `compose.local.yml`. `SGW_BASE` is in this version's docker-compose.yml, so while that file
  is not moved the Dockerfile waits, and the other files move: run `--migrate` again once it is
- a file it cannot read, a `Dockerfile.local` already there, or an `environment`, `labels`,
  `annotations` or `volumes` that `compose.local.yml` has with a tag (`!override`) stops
  `--apply` for every file, as does a mount there at the target of a moved one; so does a missing `.devcontainer/.env`, which Compose needs to
  read the files
- post-create.sh: steps added at its end go to `post-create.local.sh`; anything else is listed
- the samples and the Squid template: listed, with where the change belongs

A project from before 0.2.52 still has `.devcontainer/sgw/` (the mise layer) and a `mise.toml`
that includes it; `sgw update --apply` removes the directory and those lines, and keeps your
own tasks.
