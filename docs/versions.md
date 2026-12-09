# One version for a project

*[日本語版](versions.ja.md)*

A project runs one sekimore version: the gateway, its sidecars, the base image and the `sgw`
that updates it (#740). That version lives in one line of `sgw.toml`; the tags in
`.devcontainer/` are written from it.

## Where it lives

```toml
template = "0.3.3"        # sgw's record: the version whose template [files] holds

[sekimore]
version = "0.3.3"         # the project's version

[plugins]                 # `sgw plugin` (#743): instance = "plugin@version"
"jira" = "jira@gateway"   # a plugin built into the gateway: the gateway's version

[files]
".devcontainer/Dockerfile" = "<sha256>"   # each of sgw's files (#741: sgw rewrites them)

[local]                   # #741: the devcontainer.local.json devcontainer.json was generated from
".devcontainer/devcontainer.local.json" = "<sha256>"   # "none" when there is none
```

Follow it:

| File | Tag |
|---|---|
| `docker-compose.yml` | `ghcr.io/amakata/sekimore-gw:<version>` |
| `docker-compose.relay.yml` | the sidecars, same image and tag |
| `docker-compose.plugins.yml` | the plugins built into the gateway (#743), same image and tag |
| `Dockerfile` | `FROM ghcr.io/amakata/sgw-devcontainer-base:<version>[-<debian>]` |

- The Debian stays the project's: the suffix on the `FROM` tag (#507)
- The language images (`sgw-lang-*`) have their own versions (#378)

## How the files get it

`sgw update --apply` and `sgw init` write the tags into the files as literal tags.

Not used: `${SEKIMORE_VERSION}` from a `.env`.

- Dev Containers and plain `docker compose` read `.devcontainer/.env` alone. That file is
  per person and git-ignored, so a fresh clone would have no version
- `FROM` would need an `ARG` and `build.args`, and the Debian suffix a second variable
- `sgw verify`, `sgw update` and older `sgw` read the literal tags

Not done at `sgw recreate` either: it does not write committed files.

## Changing it

```bash
sgw update --apply              # the newest release of the project's line
sgw update --apply --to 0.3.3   # that version
```

Or edit `[sekimore] version` (no comment on that line: an older `sgw` reads it whole), then
`sgw update --apply`. Files older than it, on its line, are moved to it, as `--to <version>`
would: that release's `sgw` is installed first when it is not the one running.

Nothing moves down or changes lines on its own. `update` stops and asks for `--to` when:

- a file pins a newer version than `[sekimore] version` (named, file and tag)
- `[sekimore] version` is on another line than the files (with the UPGRADING link)
- the base is on a newer line than the gateway

A version older than the running `sgw` is not moved to: `update` says so, and moves every pin up.

Gateway and base always get the same version. A base on an older line moves up with the
gateway, as before.

## Drift

A file that pins another version than `[sekimore] version`:

- `sgw check`, `sgw recreate`: a line on stderr each, then they go on
- `sgw verify`: a failed item
- `sgw update`: says so first; `--apply` moves the file to the version, or stops (above)
- A version line that is not `X.Y.Z` is said too, in all of them

```
docker-compose.relay.yml pins 0.3.1, sgw.toml's [sekimore] version is 0.3.3: run sgw update --apply
```

This replaces the #645 line (sidecars against the gateway) in a project that has the version.

## Projects from before

`sgw.toml` with a top-level `version` and no `[sekimore]`:

- works as before: no new line in `check`, `recreate`, `verify`
- `sgw update` lists `sgw.toml: [sekimore] version records the project's version …`;
  `sgw update --apply` writes it. Commit `sgw.toml`
- An `sgw` from before reads `[sekimore] version` as its `version`; when it writes `sgw.toml`, it
  drops `[sekimore]` and `[plugins]`

## What comes next

- #743: plugins with versions of their own (`sgw plugin install <name>@<version>`, their own
  images). Today `sgw plugin install` takes the plugins built into the gateway, at its version
- #744: the host `sgw` reads `[sekimore] version` and runs that version's `sgw`
