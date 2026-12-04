# The project template

*[日本語版](template.ja.md)*

The files `sgw init --devcontainer` writes: a dev container built on `sgw-devcontainer-base`,
behind `sekimore-gw`. They live in
[relay/templates/devcontainer/](../relay/templates/devcontainer/), the readable copy; `sgw`
carries the same files, byte for byte. Do not copy them by hand.

## Files

```
<your project>/
├── sgw.toml                        # the project's version ([sekimore] version) and sgw's record of each file (docs/versions.md)
└── .devcontainer/
    ├── devcontainer.json           # also turns off the host credentials VS Code would hand dev (#392)
    ├── docker-compose.yml          # two services, dev and sekimore-gw
    ├── docker-compose.relay.yml    # the overlay for sekimore-relay (the agent socket mount, the key volume)
    ├── Dockerfile                  # FROM sgw-devcontainer-base, sgw-install-ai (Claude Code, Codex, skills), languages read-only in /opt/mise
    ├── .env.sample                 # sgw init copies it to .env
    ├── .gitignore
    ├── config/
    │   ├── config.sample.yml       # every key there is, with its default; sgw update keeps it current
    │   ├── config.yml              # yours: sgw init copies it from the sample, and update never writes it
    │   └── squid/
    │       └── squid.conf.template
    ├── scripts/
    │   └── post-create.sh          # unpacks zsh rc.d, detects agent forwarding (and stops with an ERROR)
    └── zsh-config/
        └── rc.d/                   # the project's own zsh configuration
```

## Worth knowing

- VS Code must start without `SSH_AUTH_SOCK`, which is what `sgw open` does. Opened the usual way, post-create stops with an ERROR
- devcontainer.json turns off what the Dev Containers extension would otherwise hand dev from the host: a Docker credential helper (the host's registry logins), a Git credential helper, and Git answers from VS Code's GitHub sign-in. Keep those four settings; `sgw verify` warns when dev can reach a helper
- The gateway's Web UI is published on the host's loopback only (`127.0.0.1:8080:8080`): it answers without authentication. Another host port: `"127.0.0.1:8090:8080"`, then `sgw recreate`; `sgw web` opens whichever port is published. `sgw verify` warns when it is published on any other address (`"8080:8080"` is every interface, the LAN too). dev reaches it over the gateway's network as before. On a Linux host, Docker Engine before 28.0 lets a machine on the same network segment reach a loopback-published port: use 28.0 or later
- What it cannot turn off: `BROWSER` and the `code` command open a URL in the host's browser, which does not go through the gateway. The browser shows it; nothing reads the reply back into dev
- The secret store is locked after every recreate. Locked, the relay cannot use the GitHub API; git over SSH still works
- After adding or changing an upstream in `config.yml`: `sgw restart`, then `sgw refresh`
- `sgw restart` and `sgw recreate` act on the gateway, then every sidecar service: one on the gateway's image with a `restart:` policy, or one with the sidecars' socket volume. Each container is named; one not running a few seconds later, not recreated, or crash-looping is named on stderr and the exit status is 1. `--gateway` or `--sidecars` for one side. A change to a target's `allow` / `deny` or another relay setting is read by the gateway: `sgw restart` (or `recreate`), not `sgw restart --sidecars`. `--gateway` leaves a stopped sidecar (`sekimore-github` included) stopped: `sgw recreate --sidecars` starts it
- A command sidecar `<name>` (`relay.sidecars.<name>`) is the compose service `sekimore-<name>`; `sgw recreate` recreates it with the gateway (what it keeps in memory is lost). Experimental in 0.3.0: its protocol may change in 0.3.x, so it is updated with the gateway. See [docs/sidecar-protocol.md](sidecar-protocol.md#configuration)
- Commits in dev are signed only with the operator's key on the host (`relay.signing_key`, `ssh-add` on the host); without it they are not signed, and dev never generates a key of its own
- When the project ends: `sgw revoke-project`
- The base's Debian is the tag on the `FROM` line (#507): the plain `<version>` and `<version>-bookworm` are Debian 12, `<version>-trixie` is Debian 13. `sgw init --debian trixie` writes `-trixie`; to move a project, add the suffix by hand and Rebuild Container. What differs between the two: [UPGRADING.md](../UPGRADING.md#030-alpha5-the-base-image-is-also-on-debian-13-prerelease)
- The relay's usage guide reaches the agent on its own: `sgw-agent setup` installs it at every start as the Claude Code skill `~/.claude/skills/sgw-agent/SKILL.md` and into `~/.codex/AGENTS.md`. Nothing about the relay belongs in the project's `CLAUDE.md` / `AGENTS.md`; the skill is overwritten at every start, so do not edit it. For another agent tool, put the output of `sgw-agent guide` where that tool reads its instructions

## Keeping up to date

Everything `sgw init` wrote is yours to edit. `sgw.toml` holds the project's version, which every
image tag follows ([versions.md](versions.md)), and sgw's record of what it wrote (the sha of each
file), so `sgw update` can tell a file you edited from one a new version changes. The
sha is of the file without the base tag's Debian suffix, so choosing a Debian is not an edit.

```bash
sgw update            # what is newer, which files change, what UPGRADING asks. Changes nothing
sgw update --apply    # move to it
```

`sgw update --apply`:

1. raises the gateway's `image:` tag and the `FROM` tag to the newest release of the project's
   line (`X.Y`, read off those tags), installing that release's `sgw` first when it is not the one
   running, the `FROM` tag on the Debian it names: `-trixie` stays `-trixie`, the plain tag stays
   plain. A newer line is only offered: `sgw update --to X.Y` moves there, after its UPGRADING
2. overwrites a template file that is still as sgw wrote it when this version changes it; leaves
   one you edited alone; when both happened, writes this version's file beside yours as
   `<file>.sgw-new` for you to merge (`--force` overwrites)
3. recreates the gateway, after asking
4. unlocks the store when the passphrase is stored
5. lists what only the operator can do: Rebuild Container, the [UPGRADING.md](../UPGRADING.md) sections crossed (`sgw update --notes --since <the version it moved from>`), a commit

A project from before 0.2.52 still has `.devcontainer/sgw/` (the mise layer) and a `mise.toml`
that includes it; `sgw update --apply` removes the directory and those lines, and keeps your
own tasks.
