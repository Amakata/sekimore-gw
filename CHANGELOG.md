# sekimore-gw changelog

*[日本語版](CHANGELOG.ja.md)*

One version number covers the gateway image, the relay inside it, the dev-container base image
and the `sgw` binary, so one file covers them: a release lists what changed in any of the four.

Entries are grouped **Security**, **Fix**, **Enhancement** — most urgent first —
and say what changed, with the pull request that changed it. The reasoning is in
the pull request.

The base image was a repository of its own until 0.2.45, numbered on its own; those releases
are in [base/CHANGELOG.md](base/CHANGELOG.md).

## 0.3.6 (2026-12-16)

A patch release of the 0.3 line. Nothing to change when you upgrade: `sgw update --apply`. The Redmine sidecar can read and log spent time and reach a site behind HTTP Basic auth; `sgw update --apply` offers to install the plugins `sgw.toml` lists. See UPGRADING (0.3.6) for the new options.

### Fix

- Redmine: on an older Redmine that refuses a date-time filter, `updated_on` and `created_on` are asked by the day, and a filter Redmine ignores is refused instead of answered unfiltered (#907)
- `sgw update --apply` no longer leaves a project asking twice: the plugins `sgw.toml` lists are offered for install here, so `sgw restart` and `sgw verify` approve the same set (#909)

### Enhancement

- Built-in sidecars take `credentials.basic_username` / `basic_password` for a service behind a proxy that asks HTTP Basic auth; Jira and Confluence refuse them (#904)
- Redmine `time list` / `show` / `summary` (permission `time_read`) and `time log` / `update` (permission `time_log`); `meta --kind activity` lists the activities (#906)

## 0.3.5 (2026-12-16)

A patch release of the 0.3 line. `sgw update --apply` on a new host now records the approvals, so the first start runs the approved configuration. A script that runs `sgw update --apply` without a terminal may now exit 1: see UPGRADING (0.3.5).

### Fix

- `sgw update --apply` on a new host makes the gateway's data volume and records the compose and `config.yml` approvals in it, so the first start runs them and `sgw restart` asks nothing more; a run that stops records nothing (#900)
- `sgw update --apply` with current files now runs the approval check when the data volume is missing or `config.yml` asks for something never approved; without a terminal and without `--approve` it exits 1 (#900)
- `sgw update` says when this host has approved no configuration yet, and `--apply` exits 1 when a record meets a volume of another project (#900)

## 0.3.4 (2026-12-15)

A patch release of the 0.3 line. Nothing to change when you upgrade: `sgw update --apply`. A sidecar only some people use can now say `optional: true`.

### Enhancement

- `relay.sidecars.<name>.optional: true`: a person without that sidecar's credential skips it at `sgw login` (GitHub still works), `sgw check` warns and exits 0, and a call is refused as not set up (#895)
- `project list --archived` / `--include-archived`, and `project archive` / `unarchive`: archived board items can be listed and moved (#891)

## 0.3.3 (2026-12-15)

A patch release of the 0.3 line. Nothing to change when you upgrade: `sgw update --apply`. A 0.2.x project moving to 0.3 takes 0.3.3's `sgw` for `--migrate`.

### Fix

- `sgw update --migrate` reads a 0.2 project against the 0.2 template it was given, so its own edits move into `compose.local.yml` instead of all being listed as possibly sgw's (#889)

## 0.3.2 (2026-12-14)

The release of the 0.3 line since 0.3.1 and 0.2.x: it is 0.3.2-beta.18 with its final version number, and the beta sections below say what each step changed. Coming from 0.3.1 or 0.2.x, follow UPGRADING (0.3.2): `sgw update --migrate`, then `--migrate --apply`, then `sgw update --apply --force`, then Rebuild Container.

### Security

- `config.yml` is a request: the gateway runs only the configuration approved on the host with `sgw restart`, and allows no domain until then (#797)
- Host-side protections: compose settings that weaken isolation need the host's approval, and the host's records carry a signed count (#820)

### Enhancement

- Plugins: `sgw plugin install` runs the built-in Jira, Confluence and Redmine sidecars from a compose file `sgw` owns, several instances of one kind included (#817)
- Per-person signing key: `relay.signing_key.fingerprint` takes `"{signing_key}"`, set with `sgw var set signing_key`; `sgw-agent whoami` shows the signing state (#859)
- `sgw github <command>`: the GitHub commands live under their kind's name, in `sgw-agent` too; the top-level form is deprecated and removed in 0.4.0 (#837)
- `sgw update --migrate` moves a 0.3.1 or 0.2 project's own changes into `compose.local.yml`, and `--migrate --apply` writes them; `--take-mine` keeps your value for a conflict (#874)

## 0.3.2-beta.18 (2026-12-14)

A prerelease of the 0.3 line. `sgw restart` and `sgw recreate` unlock the store before dev's setup, and setup says why a signing key does not sign. Nothing to change when you upgrade.

### Fix

- `sgw restart` / `sgw recreate`: the store is unlocked before dev's setup, so a per-person `{signing_key}` is readable by the setup; when it is still locked, one line says signing waits for `sgw unlock`, then `sgw refresh` (#881)
- `recreate` tries the stored passphrase first and asks on the terminal only after dev's setup; a terminal unlock with a per-person signing key runs the setup again (#881)
- `sgw-agent setup` reports the signing key's state (ready, not in the host agent, locked, unset, malformed, unreadable, off) from `/signing/owner`; only a key missing from the host agent asks for `ssh-add` (#881)
- A per-person value read as locked is read again before it is reported, and an unlock wakes the refresher, so `sgw refresh` signs without Rebuild Container (#881)
- The signing socket line says whose it is against dev's uid, and warns when `relay.signing_key.socket_uid` keeps git in dev from opening it (#881)
- `sgw check` / `sgw verify`: the hint for a per-person signing key is `sgw refresh`, not Rebuild Container (#881)

## 0.3.2-beta.17 (2026-12-14)

A prerelease of the 0.3 line. `sgw update --migrate` moves a service's `volumes` mount by mount. Nothing to change when you upgrade.

### Fix

- `sgw update --migrate`: a service's `volumes` move mount by mount, by target as Compose merges them; a mount added or changed is a plain entry in `compose.local.yml`, never `volumes: !override`, which stopped `--apply` (#878)
- `sgw update --migrate`: a mount you removed is listed as not moved (#878)
- `sgw update --migrate`: a missing `.devcontainer/.env` is said in one line, and a file left an edit says where its `--take-mine` is (#878)

## 0.3.2-beta.16 (2026-12-14)

A prerelease of the 0.3 line. `sgw update --migrate` shows the lines that keep your value for a conflict, and `--take-mine` writes them. Nothing to change when you upgrade.

### Fix

- `sgw update --migrate`: a key you and sgw both changed is shown with the `compose.local.yml` lines that keep yours; `--take-mine <path>` writes them, and `--apply` checks with `docker compose config` that your value holds (#874)
- `sgw update --migrate`: a gateway port moved within this host's loopback on both sides is not marked ⚠ (#874)
- `sgw update --migrate`: while docker-compose.yml is left an edit, the Dockerfile waits for it and the other files are written; what stops every file says so (#874)

## 0.3.2-beta.15 (2026-12-11)

A prerelease of the 0.3 line. `relay.signing_key` takes a per-person fingerprint, and `sgw-agent whoami` shows the signing state. Nothing to change when you upgrade.

### Enhancement

- `relay.signing_key.fingerprint` takes a per-person value, `"{signing_key}"`, set with `sgw var set signing_key`; unset or malformed, it makes the signing socket offer no key, and `sgw check` and `sgw-agent whoami` say which value to set (#859)
- `sgw var set` checks a signing key value (a whole `ssh-keygen -l` line gives its fingerprint), and `sgw login` asks for it and goes on without it (#859)
- `sgw-agent whoami` shows the signing key's state whenever `relay.signing_key` is set (`signing: optional — SHA256:… ok`), and `signing: off` when it is not (#858)

## 0.3.2-beta.14 (2026-12-11)

A prerelease of the 0.3 line. A project-wide sidecar key that names an action its kind does not have is refused when the configuration loads. See UPGRADING (0.3.2-beta.14).

### Fix

- A project-wide sidecar key (`jira:raed`) must name an action its kind has: an unknown one is refused when the configuration loads, and at the approval of a request, rather than denying nothing; run `sgw check` before upgrading (#851)

## 0.3.2-beta.13 (2026-12-11)

A prerelease of the 0.3 line. Lists in the relay, the Web UI and `sgw audit` page to the end instead of stopping at a count, `sekimore issue sub` manages sub-issues, and Jira and Confluence have no item caps. See UPGRADING (0.3.2-beta.13). The built-in sidecars are experimental.

### Security

- Updated `p521` for RUSTSEC-2026-0662 (#830)
- Sub-issues need `issue:update`, on the parent's repository and on the child's, and have no count limits (#828)

### Fix

- Jira and Confluence: items past a request's budget are shown as "not looked up", never as "outside the target" (#831)

### Enhancement

- `sekimore issue sub add`, `issue sub remove`, `issue sub list` and `issue create --parent`; `issue view` shows the parent and the progress of its sub-issues (#828)
- The Web UI and `sgw audit` lists page to the end: "Load older", the 24-hour counts grow incrementally and show a partial count as "≥N", and `sgw audit --tail N` or `--all` (#829)
- GitHub lists page to the end: one page and `--after`, or `--all`; `--offset` for comments (#832)
- The relay's own reads of GitHub go to the end within a per-request budget and fail loudly instead of returning part of a list (#832)
- Pull request lists, review threads and boards page to the end; the CLI reads boards fully (#833)
- Jira and Confluence have no item-count caps; `attachment get --id` reads one attachment directly (#831)

## 0.3.2-beta.12 (2026-12-10)

A prerelease of the 0.3 line. The host's records carry a signed count that the macOS login Keychain mirrors, `sgw init` and the first start no longer give out a project name unchecked, a project can run several instances of one plugin, and plugins publish the schema of their settings and make their targets' rules. See UPGRADING (0.3.2-beta.12). The built-in sidecars are experimental.

### Security

- The host's records carry a signed count, mirrored in the macOS login Keychain; a record that was put back, deleted or left unsigned is refused (#820)
- `sgw record reset` starts a new count. Linux has no Keychain, and the limit is documented (#820)
- Going back to an `sgw` from before this makes `sgw` refuse the record until `sgw record reset` (#820)
- `sgw init` fails closed when the Keychain cannot be read (#822)
- The first start refuses to record `DEVCONTAINER_ID` when another project holds the name, when named volumes exist that this directory did not reserve, when the gateway mounts another project's data volume, or when docker does not answer (#822)
- A plugin's settings are held to the schema it publishes; `x-sekimore-secret` is accepted only under `credentials` (#823)
- A rule a plugin makes for jira, confluence or redmine that is wider than the gateway's own is refused (`rule_wider`); each applied rule is audited as `plugin_rule` (#824)

### Fix

- `sgw init --reuse-volumes` works on an existing `.env`. A project with no recorded name is refused once and let through with `sgw init --reuse-volumes` (#822)
- Plugin sockets are under `/run/sekimore-plugins/<name>/`, one per instance; a duplicate socket is refused (#821)

### Enhancement

- `plugin: <kind>` and several instances of one kind: `sgw plugin install jira --as jira-legacy`, with resources per instance (#821)
- Plugins publish `config_schema` and `target_schema`, and the gateway validates settings and targets against them (#823)
- Plugins make their targets' rules (`POST /rule`) (#824)

## 0.3.2-beta.11 (2026-12-09)

A prerelease of the 0.3 line. `sgw plugin install` runs the built-in sidecars (Jira, Confluence, Redmine) from a compose file that `sgw` owns, `sgw` runs the host's programs by system paths, and `sgw check` / `sgw verify` warn about Docker Desktop's File sharing. See UPGRADING (0.3.2-beta.11). The built-in sidecars are experimental; their socket moves, so a project that runs one by a hand-written service must change it.

### Fix

- `sgw check` and `sgw verify` warn when Docker Desktop's File sharing holds the home folder (its default list includes `/Users`); the docs and README say how to narrow it to the project folders (#815)
- The host's programs run by their system paths, never by `PATH` (#816)
- `sgw open` finds VS Code in `/Applications` or the system paths (`SEKIMORE_VSCODE_APP`, `SEKIMORE_VSCODE_CODE` name one by hand) and runs its script with `bash -p`. A host without `/bin/bash` cannot run `sgw open` (#816)

### Enhancement

- `sgw plugin install`, `sgw plugin list` and `sgw plugin remove` manage the built-in Jira, Confluence and Redmine sidecars (#817)
- The plugins' services are in `.devcontainer/docker-compose.plugins.yml`, a file `sgw` owns and lists in `dockerComposeFile`; `sgw.toml` records them under `[plugins]` (`jira = "jira@gateway"`) (#817)
- A hand-written service for one of them gets a migration hint in `sgw plugin list`, `sgw recreate` and `sgw check`; the docs use `sgw plugin install` (#817)

## 0.3.2-beta.10 (2026-12-09)

A prerelease of the 0.3 line. `sgw init` now reserves the project name in the host's signed record, and `sgw volumes adopt` records volumes made by another compose project. See UPGRADING (0.3.2-beta.10). The built-in sidecars (Jira, Confluence, Redmine) are experimental; this release changes nothing in them.

### Fix

- The install command that `sgw` prints quotes `--proto '=https'`, so zsh does not expand it (#805)
- A declined `config.yml` says once that the approved configuration is restarted; the next steps of `sgw init` include approving `config.yml` (#808)
- `sgw check` and `sgw verify` give one warning for the volumes made by another compose project, and `sgw volumes adopt` records them in the host's signed record. An older `sgw` sees such a record as unsigned (#809)
- `sgw init` reserves the project name in the host's record, and refuses a name whose volumes exist unless `--reuse-volumes` is given (y/N on a terminal, or `--yes` off one). It needs Docker running when it writes a new `.env` (#810)

## 0.3.2-beta.9 (2026-12-08)

A prerelease of the 0.3 line. `config.yml` is now a request: the gateway runs only the configuration approved on the host, so approve it once with `sgw restart` on a terminal, and until then it allows no domain. `sgw` is installed outside the home. See UPGRADING (0.3.2-beta.9). The built-in sidecars (Jira, Confluence, Redmine) are experimental; this release changes the Jira sidecar's custom fields and `--jql`.

### Security

- **Behaviour change**: `config.yml` is a request. The gateway runs only the configuration approved on the host, kept in its database; until it is approved on a terminal (`sgw restart`), it allows no domain (#797)
- A reload that follows `config.yml`, and `freeze`, no longer apply anything (#798)
- `sgw` runs `docker` by a fixed path, with `DOCKER_CONFIG=/var/empty`, against `unix://` daemons only, and pulls anonymously. `SGW_DOCKER` and `SGW_DOCKER_HOST` name the binary and the daemon (#796)
- On macOS the store passphrase is read and written through `/usr/bin/security` (#787)
- `keychain-set` writes into `login.keychain` (#794)
- `sgw` is installed outside the home, root's (`/usr/local/bin`, or `/opt/sgw/bin` through `sudo`). `sgw update` prints the install command for such a directory; `check` and `verify` warn (#801)
- `sgw check` and `sgw verify` warn about a shared volume (#788)

### Fix

- **Behaviour change**: a loopback port is no longer asked for in the approvals. A set approved before with a loopback port line is asked once more (#786)
- `sgw init` names the project after the directory, never after the sample (#776)
- An empty `DEVCONTAINER_ID` stops `docker compose` instead of building a stack with an empty name (#788)
- Jira: `--jql` takes only the custom fields the target reads. `text~`, `filter` and app fields are refused, and `Sprint`, `Epic Link` and `Rank` need `read_fields`. An old `--next` token is refused (#795)

### Enhancement

- Jira: `issue show` no longer prints a raw `customfield_` from `fields`; add the field to `read_fields` to see it (#732)

## 0.3.2-beta.8 (2026-12-08)

A prerelease of the 0.3 line. On macOS the approvals key moves to the login Keychain, so every approval is asked once more; see UPGRADING (0.3.2-beta.8). `pr comments` and `issue comments` with `--last` need the gateway of this release. The built-in sidecars (Jira, Confluence, Redmine) are experimental; this release changes nothing in them.

### Security

- **Behaviour change**: on macOS the approvals key is kept in the login Keychain, read and written through `/usr/bin/security`. An old `~/.config/sgw/approvals.key` is ignored, and everything is approved once more (#768)
- The docs say what a dev container with privileges reaches (#781)

### Fix

- `sgw recreate`, `restart` and `update --apply` compare the stack with the template the host record says sgw wrote. Without a record, a note says some lines may be sgw's own changes (#782)
- `pr comments` and `issue comments` read past the first page, and `--last N` reads the newest N. `--last` needs a gateway of this release; an older gateway makes the CLI exit 1 (#779)
- `pr reply` to a reply goes to the thread's first comment, and comments of other pull requests are refused (#779)

## 0.3.2-beta.7 (2026-12-07)

A prerelease of the 0.3 line. `sgw update --apply` now stops on a file of sgw's you edited; see UPGRADING (0.3.2-beta.7) for the way across, and for the Web UI port and commit signing. The built-in sidecars (Jira, Confluence, Redmine) are experimental; this release changes nothing in them.

### Security

- **Behaviour change**: the Web UI is published on `127.0.0.1` only. A project that edited the port writes `"127.0.0.1:<port>:8080"`; `sgw web` opens 127.0.0.1 (#758)
- **Behaviour change**: commits are signed only with the host's key (`relay.signing_key`); dev makes no key, its old one is deleted. Without it commits are unsigned, `sgw check` warns, and signature-requiring repositories refuse them (#761)
- **Behaviour change**: compose settings that weaken isolation need the host's approval, signed with `~/.config/sgw/approvals.key`; `recreate`, `restart` and `update --apply` ask, and `sgw verify` fails on settings not approved (#765)
- The Web UI's Approvals tab shows the compose settings and their approvals, read only (#766)

### Fix

- `sgw verify` runs dev's probes on a fixed PATH of root-owned directories (#757)
- `sgw verify` probes dev's network from a container outside dev (#763)
- A flaky test no longer fails the build (#755)

### Enhancement

- **Behaviour change**: sgw's files and the project's own are apart. `.sgw-new` is gone; changes go in `compose.local.yml`, `Dockerfile.local`, `devcontainer.local.json`, `post-create.local.sh`. An edited sgw file stops `sgw update --apply` (#762)
- **Behaviour change**: `sgw update --migrate` shows what moves into the project's own files, and `--migrate --apply` writes it (#764)
- `sgw-agent` in dev comes signed from the gateway; with an older gateway dev keeps its own copy and says so (#759)

## 0.3.2-beta.6 (2026-12-04)

A prerelease of the 0.3 line. After `sgw update --apply`, commit `sgw.toml`: it now holds the project's one pinned version. The built-in sidecars (Jira, Confluence, Redmine) are experimental, and this release changes how they behave; read the bullets marked **Behaviour change** if you use one.

### Fix

- **Behaviour change** (Jira, Confluence): `page show` and `issue show` print a header line before the body; Jira markdown decodes HTML entities in text (#747)

### Enhancement

- **Behaviour change**: `sgw.toml`'s `[sekimore] version` is the one pin for the gateway, sidecars and base; `sgw update --apply` writes the tags in `.devcontainer/` from it, so commit `sgw.toml` afterwards. A file pinned off it is reported (#740)
- **Behaviour change**: the gateway serves `sgw-agent`; the dev container installs it root-owned in `/opt/sekimore/bin` and runs the gateway's version, and the image's own copy is the fallback (#742)
- `sgw check` and `sgw verify` run independent probes side by side (`verify` took 17 s with slow execs, now 2 s); `--timing` prints each step and the total on stderr. Output on stdout is unchanged (#739)

## 0.3.2-beta.5 (2026-12-03)

A prerelease of the 0.3 line: nothing in it asks anything of a project. The built-in sidecars (Jira, Confluence, Redmine) are experimental, and this release changes how they behave; read the bullets marked **Behaviour change** if you use one.

### Fix

- **Behaviour change** (Confluence): `page children` and an empty result print lines (`(no results)`); the last part says `complete: true`; a CJK wildcard query gets a hint (#711)
- Jira: type names that match nothing are sent quoted; a comments offset past the end is refused (#712)
- **Behaviour change**: `pr list` reads only what it shows, over GraphQL; new `relay.limits.upstream_body_max_bytes` (8 MiB) caps GitHub answers and is refused with one line; a panic is one line, exit 1 (#733)
- **Behaviour change**: `sgw recreate` and `sgw restart` act on the sidecars too, after the gateway, and exit 1 when a sidecar fails; `--gateway` and `--sidecars` act on one side (#734)

### Enhancement

- **Behaviour change** (Confluence): `page show --format markdown|text|raw`, markdown by default. Page and attachment names outside the target are answered alike, so `page show` of one gives 403 where it gave 404 (#721)
- **Behaviour change** (Jira): `issue show --format markdown|text|raw`, markdown by default, with Jira's standard fields; related issues are held to the target (#728)
- **Behaviour change** (Confluence): `page attachments` and `attachment get`; `--json` gives attachments a new shape. Files are written only under `~/sekimore-files` (#719)
- Jira `issue attachments` and `attachment get`, with the shared attachment limit `attachment_max` and the `attachment` permission (#735)
- Jira and Redmine `meta` list the values a target filters by; filters and settings take ids (#722)
- Built-in sidecars pace calls to the service and report `Retry-After` (#725)
- `relay.redact` masks secrets in what a built-in returns, before a long text is cut into parts and in JSON and ADF; off by default (#723)
- Confluence targets name page trees by title as well as by id: `/` separates, `\/` is a literal slash (#724)

## 0.3.2-beta.4 (2026-12-02)

A prerelease of the 0.3 line: nothing in it asks anything of a project. The built-in sidecars (Jira, Confluence, Redmine) are experimental, and this release changes how they behave; read the bullets marked **Behaviour change** if you use one.

### Fix

- **Behaviour change**: `sgw-agent --json` prints one JSON document on stdout; the message, where there is one, is in a `message` field (#695)
- **Behaviour change** (Confluence): search text is sent as one escaped CQL string, so a query is words, "phrases" and a trailing `*`; operators are read as words (#702)
- Confluence on Data Center: `page tree` and `page children` use the children call; one that shows nothing says nothing of reads spent (#702)
- **Behaviour change** (Jira): filter names are resolved by id, localized or untranslated. `issue show` refuses an outside issue as it does a missing one. A label with whitespace is refused (#703)

### Enhancement

- **Behaviour change** (Confluence): `page show` returns 30,000 characters at a time, with `--offset`, `--max` and `--outline`; a part says `complete: false` (#706)
- **Behaviour change** (Confluence): a list and a search print a line a page (#704)
- Confluence `--tz` for list and search sets the time zone dates are read in (#705)
- Jira `issue show` pages the comments with `--comments-offset` (#703)

## 0.3.2-beta.3 (2026-12-02)

A prerelease of the 0.3 line: nothing in it asks anything of a project. The built-in sidecars (Jira, Confluence, Redmine) are experimental, and this release changes how they behave; read the bullets marked **Behaviour change** if you use one.

### Fix

- **Behaviour change** (Confluence): `body.allow: ["*"]` now allows only the known-safe macros; any other must be named. A user mention needs `mention` in `body.allow`. `page create` is refused in a label-narrowed target (#679)
- Confluence on Data Center: list and search show their items; a result missing its ancestors or labels is read by id where the rule needs them, and left out if still unknown (#674)
- **Behaviour change** (Redmine): a listing is ordered by id, newest first; `--sort updated` gives the change order. `tracker_id` is refused where the target sets `transitions`. A status an issue already has is not an error (#675)
- **Behaviour change** (Jira): a write follows the read exclusions as well as the write ones. Issue types are looked up by id, a Cloud page token is sealed with its query, and a search is ordered by `updated`, then key (#688)
- `sgw-agent` shows a target listing's items together with the next-page message, where it showed the message alone (#672)

### Enhancement

- **Behaviour change**: `sgw-agent` prints an item's `text` as text after the JSON, as `page show` and `issue show` do. `--json` keeps it in the JSON (#688)
- **Behaviour change**: list and search items of Jira and Redmine are a short fixed shape with a `line`, and `sgw-agent` prints the lines; `show` keeps the whole issue. `--json` gives every field (#689)
- Confluence `page children` and `page tree` list the pages below one, and `sgw-agent` prints a tree as the indented tree (#686)
- `--since`, `--sort updated`, `--assignee`, `--author` and `--updated-by` on Jira, Confluence and Redmine lists and searches; Redmine has no `--updated-by` (#683)
- Jira and Redmine filters `--status`, `--type`, `--priority`, `--version`, `--parent`, `--due`, `--label` and `--created-since` (#689)
- `--tz` and `relay.sidecars.<name>.timezone` set the time zone a built-in reads dates in; the default is UTC (#687)

## 0.3.2-beta.2 (2026-12-02)

A prerelease of the 0.3 line: nothing in it asks anything of a project. A project that added `depends_on` to `sekimore-github` in `docker-compose.relay.yml` by hand may get a `.sgw-new` for that file at `sgw update`; take it.

### Fix

- `sgw-agent setup` tries the whole own /24 on a larger subnet, so a gateway at `.3` on a /16 is found. The template's `sekimore-github` depends on the gateway (#665)

### Enhancement

- The built-in sidecars (Jira, Confluence, Redmine) take an optional `path`, for an instance served under a context path, as Data Center and Redmine often are (#667)

## 0.3.2-beta.1 (2026-12-02)

A prerelease of the 0.3 line: nothing in it asks anything of a project. The new permissions are off by default, and the built-in sidecars (Jira, Confluence, Redmine) are experimental and do nothing unless `config.yml` configures them.

### Enhancement

- Sidecar protocol versions: the gateway sends the versions it speaks, a sidecar answers `protocol`, and a mismatch is refused with both versions. A sidecar without `protocol` is still accepted. A sidecar can answer `unsupported` (#623)
- Permissions have a service-neutral shape: `relay.project.permissions` takes a map per service, then per logical name, then `allow` / `deny`. A key that is not a service is ignored with a warning, as in 0.3.1 (#625)
- `sgw update --apply` moves every pin, the forge sidecar's included; `sgw check` and `sgw verify` warn when a sidecar's pin is not the gateway's (#653)
- `issue list` and `pr list` filter by milestone, assignee, author, date and sort, and `pr list` by label, requested reviewer and draft; lines show the milestone, and on pull requests the requested reviewers and review state (#654)
- `issue milestone` and `pr milestone` set or clear a milestone, and `milestone list` reads them. New permissions `issue:milestone` and `pr:milestone`, off by default: 38 permissions (#654)
- `project list` filters (`--status`, `--field`, `--iteration`, `--assignee`, `--milestone`, `--labels` and more) and prints `--json`; `project summary` counts items by Status or assignee (#655)
- Command sidecars have targets, and the gateway has a framework for built-in command sidecars that run inside it; `sgw check` and `sgw verify` call each built-in's `/verify` (#656)
- Built-in Jira sidecar, experimental: Cloud and Data Center, issues read and written only in the Jira projects `config.yml` names. Off unless configured (#657)
- Built-in Confluence sidecar, experimental: read and comment on pages in the spaces `config.yml` names, Cloud and Data Center. Off unless configured (#658)
- Confluence sidecar, experimental: create and update pages, each its own permission, with the body checked against what the target allows (#660)
- Built-in Redmine sidecar, experimental: issues and wiki pages held to the Redmine projects `config.yml` names. Off unless configured (#659)

## 0.3.1 (2026-12-02)

### Enhancement

- `issue list` and `pr list` show the assignees of an item (`assignees: a, b` in the text line, nothing for an unassigned item; `assignees` in `--json`). With a sidecar older than the gateway, the listing works and has no assignees (#647)

## 0.3.0 (2026-12-01)

The first release of the 0.3 line: the 0.2-compatible version, with the gateway rewritten in Rust and no Python in the image. A 0.2 project's `config.yml` and the `sgw` / `sgw-agent` commands keep working, with the exceptions UPGRADING lists. New behind the gateway, experimental in 0.3.0: forge relays (the GitHub API through a sidecar) and command sidecars. The dev base is on Debian 12 (the plain tag, as in 0.2) or Debian 13 (`-trixie`). Before moving, read "From 0.2 to 0.3" in UPGRADING; from 0.2.88 the move is `sgw update --apply --to 0.3`. The bullets are the changes since 0.2 an operator should know; the prerelease sections below have the rest. Since 0.3.0-beta.2, nothing changed but the version and the documentation.

### Security

- The Web UI escapes every value it shows and is sent with a Content-Security-Policy: a DNS query name chosen in dev could put script into the operator's page (#614)
- Every line Squid logs is a row of `proxy_logs`: a client could keep a request out of the log database with an undecodable byte or a malformed line. Such rows are marked in a new `note` column (#589)

### Fix

- An `allow_ips` / `block_ips` range over 1,024 addresses is refused instead of cut short, which left part of a `block_ips` range open: the gateway does not start with one. Write a CIDR; `sgw config` names it (#584)

### Enhancement

- The gateway's core (DNS, the firewall, Squid's management, start-up, reload, the watchers) runs in Rust, held to the 0.2 Python by an equivalence harness. A save by rename is seen; a stop takes about a second (#565)
- The gateway image has no Python: `debian:trixie-slim`, no interpreter, `uv` or pip. `SEKIMORE_CORE` set to anything but `rust` stops it. An `sgw` older than 0.3.0-alpha.5 must be updated first (#573)
- GitHub sits behind a forge relay interface; `relay.sidecars.github` sends the agent's API calls through the `sekimore-github` sidecar. Without it the gateway serves the API as in 0.2 (#333)
- Command sidecars, experimental in 0.3.0: a sidecar brings its own commands (`sgw-agent <sidecar> …`), which the gateway checks and audits. See `docs/sidecar-protocol.md` (#367)
- The dev base is also published on Debian 13 (`<version>-trixie`); the plain tag stays Debian 12. `sgw init --debian` chooses one, and `sgw update` keeps a project's Debian (#514)
- The template installs languages into `/opt/mise`, read-only, and `/usr/local/share` stays root's. A Dockerfile that installs languages the way the template did before 0.2.73 must change (#377)
- The Web UI is served by `sekimore-relay serve`, without `/docs`, `/redoc`, `/openapi.json` or a per-request access log (#503)
- `sgw update` stays on the project's line and announces a newer one. From 0.2.87, `--to 0.3` moves a 0.2 project; a project on a 0.3.0 alpha or beta moves to 0.3.0 with plain `sgw update --apply` (#621)
- `sgw verify` checks that the gateway, each sidecar and dev's base run the versions the project pins, and says which to fix: `sgw recreate` or Rebuild Container (#586)

## 0.3.0-beta.2 (2026-12-01)

### Fix

- The 0.3 template's Dockerfile had fallen behind 0.2's: a project moved from 0.2.87 lost the Rust toolchain (`/opt/rustup`), and the Python attestation switch covered the whole image, not one command. The template is 0.2.87's again (#635)
- Affected: a project moved to, or created on, a 0.3.0-alpha or beta template. Take the fix with `sgw update --apply`; if you edited the Dockerfile, merge `Dockerfile.sgw-new` (#635)
- `tools/` now fails when the 0.3 template or base loses a line the 0.2 line has (#635)
- `sgw update` never moves a project down a line: it refuses before installing anything and prints the way back; after a self-update that stops, it says how to put the previous `sgw` back (#636)
- `sgw recreate` removes the containers of services the project's compose files no longer define (a 0.3 sidecar left running after going back to 0.2) (#636)
- Wording: the version table's columns, an older target shown as older, a pins-only template change said so, the help's list of commands that keep their group (#636)

### Enhancement

- Moving to another line, the preview and `--notes` say what an `sgw` of the other line cannot show (its file list and UPGRADING sections) and where to read; `sgw update --notes --since X.Y.Z` (#636)
- The 0.3 `sgw` lists "From 0.2 to 0.3" among the UPGRADING sections when a move crosses lines (#636)
- Docs: UPGRADING "From 0.2 to 0.3" corrected after a trial move there and back (#636)

## 0.3.0-beta.1 (2026-12-01)

This is the first beta: 0.3.0 is feature-complete as the 0.2-compatible version. What remains before 0.3.0 is trying the move on real 0.2 projects.

### Security

- russh 0.65.2 -> 0.65.4, for the advisories fixed in 0.65.3 and 0.65.4 (GHSA-xm3f-jwj9-3x8m, GHSA-7qgr-cjxw-6vjf) (#626)

### Fix

- `sgw update` run again after a self-update on a Linux host failed: the replaced binary's path read as "... (deleted)" (#621)

### Enhancement

- `sgw update` stays on the project's own line (0.3.x): a newer line is announced with the command, not taken. `--to X.Y` and `--to X.Y.Z[-pre]` choose one; plain `sgw self-update` stays on its line too (#621)
- A project on 0.2.87 or later moves to this line with `sgw update --apply --to 0.3.0-beta.1` (#621)

## 0.3.0-alpha.11 (2026-12-01)

0.3.0-alpha.10 was tagged but never published: its publish failed. This release has what it was to have.

### Security

- The Web UI put values from data into the page without escaping: a DNS query name (a client in dev chooses it), resolved addresses, configuration values. A client in dev could put markup and script into the operator's page. Update (#614)
- Every value is now escaped, the page has no inline handlers, and it is sent with a Content-Security-Policy plus `nosniff` and no-referrer headers. The Web UI is read-only: it has no endpoint that changes state (#614)
- The proxy follower records a URL holding a non-breaking space (U+00A0) whole; the row's `url` was cut there. The dashboard shows control and bidirectional-control characters escaped, so they are visible (#612)

### Fix

- `scripts/release-tags.sh` reads its input for a prerelease; the publish of 0.3.0-alpha.10 failed on it (#616)
- The action `UNKNOWN` has its own style on the dashboard (it was drawn as blocked) (#601)
- `sgw verify` warns about a missing AI tool only if the project asked for it; `sgw-install-ai` records what it installed in `/etc/sgw-ai-tools` (#602)
- The board lines of `sekimore-relay config` and `sgw-agent whoami` are decided on the repository a call resolves to, with its mode (#604)
- A release of an older line never moves `latest` or the `X.Y` tags back; a prerelease takes none of them. `scripts/release-tags.sh` decides, and a `Latest Release` workflow runs when a Release is published (#608)

### Enhancement

- `sgw verify` fails, and `sgw recreate` and `sgw check` say so, when `sgw` is older than the versions the project pins (#603)
- Docs: 0.3.0 is the 0.2-compatible version, and command sidecars are experimental in 0.3.0. UPGRADING has the steps from 0.2 to 0.3 and what does not carry over (#611)

## 0.3.0-alpha.9 (2026-11-30)

### Security

- Every line Squid logs is now a row in `proxy_logs`: a client could keep its own request out of the log database with an undecodable byte, a result outside the known lists or a malformed line. Such rows are marked in a new `note` column (#589)
- The proxy follower retries a failed read, open or seek instead of ending until the gateway restarts; the gateway no longer removes or replaces a reload-window file it has not read, so an operator's `reload-freeze` is kept (#589)

### Fix

- An `allow_ips` / `block_ips` range over 1,024 addresses is refused when the config is read (start: the gateway does not start; reload: refused) instead of cut short, which left part of a `block_ips` range unblocked. Write a CIDR (#584)
- `sgw config` and `sgw verify` report an oversized `allow_ips` / `block_ips` range, with the CIDRs that cover it (#584)
- `sekimore-relay config`, `sgw-agent whoami` and the Web UI show a read-only repository's permissions as `authorize` decides them: its reads, not the project's writes (#585)
- The proxy follower follows a rotated `access.log` by name, as `tail -F` does, and reads a file truncated in place from its start (#583)
- A whole IPv6 source address is recorded in `firewall_blocks` (it was cut to `2001` for `2001:db8::1`) (#583)
- `maint reload-status` reports the window the gateway itself opened, from `/data/reload-window.json`, and says closed once it has passed (#583)

### Enhancement

- dev's start-up names a gateway on another version than dev's own and says to run `sgw recreate` on the host (#586)
- `sgw verify` checks that the gateway, each forge sidecar and dev's base run the versions the project pins, and says which to fix: `sgw recreate` or Rebuild Container (#586)

## 0.3.0-alpha.8 (2026-11-30)

### Security

- Merged 0.2.85, on the built-in and the sidecar path: `pr merge` refuses a pull request whose base is outside `repos[].bases`, or whose head is outside `push` or in a fork unless `merge_any_head` is true; add the branch to `bases`, or set it (#579)
- Mixed versions: an old sidecar beside this gateway cannot answer the merge check, so `pr merge` is refused with a message until `sgw recreate`; a new sidecar refuses a merge from an old gateway (#579)
- curve25519-dalek 5.0.0 -> 5.1.0, for RUSTSEC-2026-0620 (#576)

### Fix

- Merged 0.2.85: `pr merge --delete-branch` on a fork's pull request deleted this repository's own branch of the same name; it now deletes only when the head is in the same repository (#579)
- Merged 0.2.85: the listing commands of `sgw-agent`, `sekimore-relay` and `sgw` end quietly when their reader goes away (`... | head`) instead of panicking with "Broken pipe" (#579)

### Enhancement

- The gateway image has no Python: it is built on `debian:trixie-slim` and holds no interpreter, `uv` or Python package; the repository has none either. 96 -> 80 MB compressed (arm64) (#573)
- `SEKIMORE_CORE=python` is gone: the gateway refuses to start with it; remove the line from the compose file before `sgw recreate` (#573)
- An `sgw` older than 0.3.0-alpha.5 must be updated first: its commands that ran Python in the gateway fail with a message saying so (#573)

## 0.3.0-alpha.7 (2026-11-29)

### Security

- Merged 0.2.83: start-up seeding admitted a name in `allow_domains` that is also blocked, ignored or given a `deny` handler; it now asks the DNS server's own question (#551)
- Merged 0.2.84: the generated `squid.conf` allowed any request to an address in `resolve_allow_cidrs` or on the gateway's own network, whatever the name; the exception now only lifts the address deny (#560)
- Merged 0.2.84: a project's Squid template that carries `http_access allow allowed_destinations` is refused, with the line named; remove that line (#560)

### Fix

- Merged 0.2.84: a project made from the template had its Squid template mounted where the gateway did not read it; the gateway reads that path too, and `sgw verify` checks that Squid runs the generated configuration (#562)

### Enhancement

- The gateway's core (DNS, the firewall, Squid's management, start-up, reload and the watchers) runs in Rust by default, as `sekimore-relay gateway --core`, held to the Python core by the equivalence harness (#565)
- The core is the Python orchestrator written in Rust inside `sekimore-relay gateway`, with a new comparison in the equivalence harness; `gateway --core` runs it (#556)
- `SEKIMORE_CORE=python` in the gateway service's compose environment (never `config.yml`) keeps the Python core for this version; the next version removes it. An unknown value refuses to start (#565)
- A saved `config.yml` is noticed however the editor wrote it; the Python watcher missed a save made by rename. Two saves within a second are applied as one (#565)
- `docker stop` and `sgw recreate` end the gateway in about a second instead of ten, with a clean-up and nothing forwarded meanwhile (#565)
- If the core exits it is restarted with the default deny held in between, where the container used to stop; it stops for good only when the default deny cannot be set (#565)
- Merged 0.2.83: an entry of `repos[].bases` may be a glob (`bases: [main, "feat/*"]`) (#555)

## 0.3.0-alpha.6 (2026-11-29)

### Security

- Merged 0.2.81: a reload applies `resolve_deny_cidrs`, `resolve_allow_cidrs` and `proxy.direct_egress`; it kept the old ones until a restart, the first two without saying so. Update (#534)
- Merged 0.2.81: a reload withdraws domains admitted with an address that is denied now and empties the DNS cache when the ranges change; a key it cannot apply is logged by name and keeps its old value everywhere (#534)
- Correction to 0.3.0-alpha.5: it said a reload withdraws every admission after a switch to `direct_egress: deny`. It did not: the reload never passed the switch on to DNS, so nothing was withdrawn until this release (#534)
- Merged 0.2.81: the upstream proxy credential's hold stays on with `{key}` references and a locked or unavailable store; an unusable stored credential holds from start, not from the first check about 5 seconds later (#536)
- Merged 0.2.81: the upstream proxy user name and password are written into Squid's configuration escaped, and Squid's error output is masked before it is logged, as it quotes the password (#536)

### Enhancement

- Merged 0.2.80: the gateway image installs `docker-cli` instead of `docker.io`, without Recommends: 646 MB -> 308 MB installed. `git`, the Docker engine, Debian's `python3` and `less` are gone from `sgw shell` (#528)
- Merged 0.2.82: the gateway image no longer holds `uv`, `pip`, `dig` or `nslookup`; in `sgw shell`, `getent hosts` answers what `dig` did (#545)
- The firewall, the static addresses and the host-side rules are written in Rust beside the Python and held to it by the equivalence harness; not wired into the running gateway yet, so nothing changes in a running gateway (#522)
- The DNS server is written in Rust beside the Python and held to it by the equivalence harness; not wired into the running gateway yet, so nothing changes in a running gateway (#529)
- Squid's management is written in Rust beside the Python and held to it by the equivalence harness; not wired into the running gateway yet, so nothing changes in a running gateway (#539)

## 0.3.0-alpha.5 (2026-11-28)

### Security

- Merged 0.2.79: with `allowed_ports` empty (the default), a name a reload removed from `allow_domains` stayed allowed until restart. `remove_domain` now deletes the rule `setup_domain` added. Update; a restart also clears it (#513)
- Merged 0.2.79: a reload withdraws every admission DNS would no longer make: names under a dropped wildcard, names newly blocked, names the relay took over, and all names after a switch to `direct_egress: deny` (#513)
- Merged 0.2.79: the gateway refuses to start (exit 1) when it cannot flush the filter table, set the INPUT/FORWARD DROP policy or insert the `block_ips` rule; the proxy log follower skips and counts a line that is not UTF-8 (#516)

### Enhancement

- The log followers and `maint` are Rust: the new process `sekimore-relay gateway` holds the followers; `sekimore-relay maint` has the reload-window and database commands (`python -m src.maint` is a shim). `sgw` needs no Python in the gateway (#509)
- The followers start with the container and the proxy follower waits for `access.log`; `maint`'s `--help` and refusal wording differ from argparse's (#509)
- The base image is published for Debian 13 as `<version>-trixie` beside `<version>-bookworm`; the plain tag stays Debian 12. `sgw init --debian` chooses one, and `sgw update` keeps a project's suffix (#514)
- The repository's own tools and checks are Rust (`tools/`), not Python. Nothing changes in the images (#508)
- Merged 0.2.79 (#518)

## 0.3.0-alpha.4 (2026-11-28)

### Enhancement

- the sidecar template in `examples/` is now Go (standard library only) with a Dockerfile; `sidecar.py` is gone. Copies of the Python template keep working (#500)
- the Web UI is served by `sekimore-relay serve`, which always starts (Web UI only when there is no git-relay); `fastapi`, `uvicorn`, `websockets` and `python-multipart` are gone (#503)
- the Web UI no longer has `/docs`, `/redoc` or `/openapi.json`, logs no request except at debug level, and limits connections (128 HTTP, 64 WebSocket); "upstream auth" can lag an unlock by up to 1 s (#503)
- `serve` is restarted if it exits; the store then needs `sgw unlock` again (#503)
- `config.yml` is read a second time in Rust, matching the Python reading, with a harness that compares the two; nothing changes in a running gateway. A first step of moving the gateway off Python (#502)

## 0.3.0-alpha.3 (2026-11-27)

### Security

- url 2.5.8 -> 2.5.9 and form_urlencoded 1.2.2 -> 1.2.3, for RUSTSEC-2026-0592; merged from 0.2.78 (#488)

### Fix

- the gateway opens its DNS before the allow list resolves: names are looked up eight at a time with a 15 s bound each, so an unreachable resolver no longer keeps DNS shut for minutes (#483)
- an upstream that answers 401 to the relay's token is reported as that, with `sgw login`: in the board denial, in `sgw verify`, and in `sgw check`, which now asks the upstream whether the token is accepted (#484)
- a name the relay answers for keeps its real address out of the allow ipset on queries from the gateway itself and on cache refresh, as it already did elsewhere (#486)
- `ci log` works through the sidecar: the gateway fetches the redirected job log (https, public addresses, no credential). The API client no longer follows a redirect off the API's origin, so storage on a private address is refused (#491)
- `issue update --help` shows its own text for `--title`; `sgw update`'s table keeps its columns on a prerelease (#489)

### Enhancement

- `sgw recreate` recreates the `sekimore-<name>` services of the sidecars in `config.yml`; adding a command sidecar needs `sgw recreate`, not Rebuild Container. The template README says what each change needs (#489)
- `/describe` takes an optional one-line `about`, which `sgw-agent --help` shows for a sidecar. The gateway checks the text a sidecar puts on the terminal: a describe with a newline or `[` `]` in a help text is now refused (#489)
- Merged 0.2.78 (#492)

## 0.3.0-alpha.2 (2026-11-17)

### Security

- Merged 0.2.75 – 0.2.77: crypto-bigint and ctutils (#457); dnspython, opentelemetry-api, certifi, quinn-proto, quinn-udp, russh, rusqlite, rustix and pageant, for the advisories that failed `audit` (#475)

### Enhancement

- `/usr/local/share` stays root's, and the template installs its languages into `/opt/mise` as root, read-only, with no `installs-default` copy; rust becomes each person's. See `docs/languages.md` (#377)
- Merged 0.2.73 – 0.2.76: mise 2026.10.17 and a shared `/opt/mise` for root (#441); sgw no longer takes the project from `MISE_PROJECT_ROOT` (#446)
- Merged 0.2.75 – 0.2.76: Squid is reconfigured when the upstream proxy's name resolves again, and `sgw check` tells a missing upstream from a bad credential (#457); `negative_dns_ttl` comes with the generated upstream block (#460)

## 0.3.0-alpha.1 (2026-10-06)

### Enhancement

- A `vX.Y.Z-pre` tag publishes only its own version tag on GHCR and a Release marked prerelease; `0.3`, `0` and `latest` stay on the 0.2 line (#326)
- `sgw update` compares versions the SemVer way: `0.3.0-alpha.N` sorts below `0.3.0`. A 0.2 sgw is never offered a prerelease; a prerelease sgw is offered the newest version (#327)
- GitHub sits behind a forge relay interface, built into the gateway: the gateway checks and authorizes, the relay makes the upstream calls. Behaviour is unchanged (#332)
- `relay.sidecars.github` sends the agent's API calls through the `sekimore-github` sidecar (the gateway's image, over a Unix socket); git and the operator's commands stay in the gateway. The template's relay overlay ships it (#333)
- Command sidecars: a sidecar under any other name brings its own resources, credentials from the secret store and commands; the gateway checks the permission and the arguments before it calls `POST /command` (#367)
- `GET /relays` lists each relay and its commands. `sgw-agent setup` saves it and adds the sidecars' guides to the skill file; `sgw-agent <sidecar> <words>` runs a command sidecar's commands (#368)
- `docs/sidecar-protocol.md` describes the command sidecar protocol; `examples/sidecar-template` is a working sidecar in standard-library Python (#369)

## 0.2.89 (2026-12-02)

### Enhancement

- `issue list` and `pr list` show the assignees of an item (`assignees: a, b` in the text line, nothing for an unassigned item; `assignees` in `--json`) (#646)
- Docs: the README and UPGRADING say that 0.3.0 is out and that this branch is the 0.2 line; RELEASING describes the two lines (#642)

## 0.2.88 (2026-12-01)

### Fix

- `sgw update` never moves a project down a line: it refuses before installing anything and prints the way back (it used to replace `sgw` and then fail) (#637)
- A 0.2 `sgw` reads the pins of a 0.3 project (it refused them as "not pinned to an X.Y.Z tag") (#637)
- `sgw recreate` removes the containers of services the project's compose files no longer define, such as a 0.3 sidecar left running after going back to 0.2 (#637)
- Wording: the version table's columns, an older target shown as older, the help's list of commands that keep their group (#637)

### Enhancement

- Moving to another line, the preview says what this `sgw` cannot show (the other line's file list and UPGRADING sections) and where to read; `sgw update --notes --since X.Y.Z` prints the sections from a version (#637)

## 0.2.87 (2026-12-01)

### Security

- The Web UI put values from data into the page without escaping: a DNS query name (a client in dev chooses it), resolved addresses, configuration values. A client in dev could put markup and script into the operator's page. Update (#613)
- Every value is now escaped, the page has no inline handlers, and it is sent with a Content-Security-Policy plus `nosniff` and no-referrer headers. The Web UI is read-only: it has no endpoint that changes state (#613)
- The proxy follower records a URL holding a non-breaking space (U+00A0) whole; the row's `url` was cut there. The dashboard shows control and bidirectional-control characters escaped, so they are visible (#610)
- russh 0.65.2 -> 0.65.4, for the advisories fixed in 0.65.3 and 0.65.4 (GHSA-xm3f-jwj9-3x8m, GHSA-7qgr-cjxw-6vjf) (#570)

### Fix

- `sgw update` run again after a self-update on a Linux host failed: the replaced binary's path read as "... (deleted)" (#620)
- A release of an older line never moves `latest` or the `X.Y` tags back; a prerelease takes none of them. `scripts/release-tags.sh` decides, and a `Latest Release` workflow runs when a Release is published (#609)
- `scripts/release-tags.sh` reads its input to the end for a prerelease, so the writer is not ended by SIGPIPE (#617)

### Enhancement

- `sgw update` stays on the project's own line (0.2.x): a newer line is announced with the command (`sgw update --to 0.3`), not taken. `--to X.Y` and `--to X.Y.Z[-pre]` choose one; plain `sgw self-update` stays on its line too (#620)
- Take 0.2.87 before 0.3.0 is published: an older `sgw` still moves a project to the newest release, whatever its line (#620)

## 0.2.86 (2026-11-30)

### Security

- Every line Squid logs becomes a row in `proxy_logs`: a client could keep its request out of the log with an undecodable byte, an unknown result or a malformed line. A new `note` column marks such rows; an unknown result shows as `unknown` (#592)

### Fix

- The proxy log follower retries a failed open or read instead of ending until the gateway restarts (#592)

## 0.2.85 (2026-11-30)

### Security

- `pr merge` looks the pull request up and refuses one whose base does not match `repos[].bases`; it checked nothing about the pull request before, so `bases` did not limit merges. Add the branch to `bases` if the agent merges into it (#572)
- `pr merge` also refuses a pull request whose head is outside `push` or in a fork, unless `repos[].merge_any_head` is true; set it if the agent merges pull requests it did not open. The merge is pinned to the head commit checked (#572)
- curve25519-dalek 5.0.0 -> 5.1.0, for RUSTSEC-2026-0620 (#575)

### Fix

- `pr merge --delete-branch` on a fork's pull request deleted this repository's own branch of the same name; it now deletes only when the head is in the same repository (#572)
- The listing commands of `sgw-agent`, `sekimore-relay` and `sgw` end quietly when their reader goes away (`... | head`) instead of panicking with "Broken pipe" (#574)

## 0.2.84 (2026-11-29)

### Security

- The generated `squid.conf` allowed any request to an address in `resolve_allow_cidrs` or on the gateway's own network, whatever name it was for, `allow_domains` or not, or a bare address. That exception now only lifts the address deny (#559)
- Affected: every gateway with the proxy enabled, for hosts on the gateway's own network; projects with `resolve_allow_cidrs`, for hosts in those ranges. Update (#559)
- A project template that carries `http_access allow allowed_destinations` itself is refused, with the line named in the log (#559)

### Fix

- A project made from the template mounts its Squid template at `/etc/squid/templates/`, which the gateway did not read, so Squid refused every request. The gateway reads that path too when `/etc/squid/squid.conf.template` is absent (#561)
- `sgw verify` checks that Squid runs the generated configuration (#561)

## 0.2.83 (2026-11-29)

### Security

- Start-up seeding admitted a name in `allow_domains` that is also blocked, ignored or given a `deny` handler: DNS refused it, but its address stayed in the allow ipset until a reload. It now asks the DNS server's own question (#550)
- Affected: a configuration where an allowed name is also in `block_domains` (exact or wildcard), `ignore_domains` or a `deny` handler. Update; until then a reload, or removing the name from `allow_domains`, clears it (#550)

### Enhancement

- An entry of `repos[].bases` may be a glob, matched like `push` and `tags` (`bases: [main, "feat/*"]`). An entry without `*` or `?` means what it did; a glob gives no right to push to the branches it matches (#552)
- `refs/pr/<branch>` stays refused whenever `bases` is not empty, glob or not (#552)

## 0.2.82 (2026-11-29)

### Enhancement

- the gateway image no longer holds `uv`, `pip`, `dig` or `nslookup` (uv runs only during the build; no `bind9-dnsutils`): about 122 MB -> 101 MB compressed on arm64. In `sgw shell`, `getent hosts` answers what `dig` did (#543)

## 0.2.81 (2026-11-29)

### Security

- A reload now applies `resolve_deny_cidrs`, `resolve_allow_cidrs` and `proxy.direct_egress`; it used to keep the old ones until a restart, the first two without saying so. Update (#532)
- A reload withdraws the domains admitted with an address that is denied now, and empties the DNS cache when the ranges change (#532)
- For a key a reload cannot apply, it logs the key by name and keeps the old value everywhere, instead of leaving the components and the running config disagreeing (#532)
- Correction to 0.2.79: it said a reload withdraws every admission after a switch to `direct_egress: deny`. It did not: the reload never passed the switch on to DNS, so nothing was withdrawn until this release (#532)
- The upstream proxy credential's hold stays on when the credential is given as `{key}` references and the store is locked or unavailable; it was off, so requests went upstream without the credential (#535)
- An unusable stored upstream proxy credential now holds from start, not from the first check about 5 seconds later (#535)
- The upstream proxy user name and password are written into Squid's configuration escaped, so any password reaches the upstream unchanged and cannot alter the configuration (#535)
- Squid's error output is masked before it is logged: its "Bungled" message quotes the line, password included (#535)

## 0.2.80 (2026-11-29)

### Enhancement

- the gateway image installs `docker-cli` instead of `docker.io`, without Recommends: 90 packages fewer, 646 MB -> 308 MB installed. `git`, the Docker engine, Debian's `python3` and `less` are gone from `sgw shell` (#525)

## 0.2.79 (2026-11-28)

### Security

- With `allowed_ports` empty (the default), a config reload left a removed name allowed until restart. `remove_domain` now deletes the rule `setup_domain` added. Update; a restart also clears it (#512)
- A reload now withdraws every admission DNS would no longer make: names under a dropped wildcard, names newly blocked, names the relay took over, and all names after a switch to `direct_egress: deny` (#512)
- The gateway refuses to start (exit 1) when it cannot flush the filter table or set the INPUT/FORWARD DROP policy, or cannot insert the `block_ips` rule, instead of carrying on without them (#515)

### Fix

- The proxy log follower skips and counts a line that is not UTF-8 instead of stopping for good, so proxy requests keep reaching the log database and the Web UI (#515)

## 0.2.78 (2026-11-27)

### Security

- url 2.5.8 -> 2.5.9 and form_urlencoded 1.2.2 -> 1.2.3, for RUSTSEC-2026-0592 (#487)

## 0.2.77 (2026-11-17)

### Security

- dnspython 2.9.0 -> 2.9.2, opentelemetry-api 1.45.1 -> 1.45.2 and certifi 2026.7.22 -> 2026.10.23, for CVE-2026-128089, CVE-2026-126360 and GHSA-6q48-6c7w-9gw2 (#475)
- quinn-proto 0.11.18 -> 0.11.19, quinn-udp 0.5.15 -> 0.5.16, russh 0.63.3 -> 0.65.2, rusqlite 0.40 -> 0.41 (libsqlite3-sys 0.39.1), rustix 1.1.5 -> 1.1.6 and pageant 0.2.3 -> 0.2.5, for RUSTSEC-2026-0523, -0524, -0538, -0495, -0459 and -0486 (#475)

## 0.2.76 (2026-10-28)

### Fix

- the 5-second `negative_dns_ttl` from 0.2.75 comes with the generated upstream proxy block, so it reaches deployments that mount their own Squid template (#460)

## 0.2.75 (2026-10-28)

### Security

- crypto-bigint 0.7.5 -> 0.7.10 and ctutils 0.4.2 -> 0.4.6, for RUSTSEC-2026-0387 and -0385 (#457)

### Fix

- the gateway reconfigures Squid when the upstream proxy's name resolves again, or when Squid's own lookup of it failed and the name now resolves; before, a name looked up while the VPN was down left Squid answering 500 until a restart (#457)
- `sgw check` tells a Squid with no usable upstream proxy (500 `ERR_CANNOT_FORWARD`) from a bad credential and points to `sgw restart`; right after a restart it waits up to 10 s for Squid to listen (#457)

## 0.2.74 (2026-10-21)

### Fix

- sgw no longer takes the project from `MISE_PROJECT_ROOT`; a VS Code started by an older sgw open handed it to its terminals, so sgw acted on another project (#446)
- the devcontainer template installs its languages into `/opt/mise` (rust through rustup into `/opt/rustup` and `/opt/cargo`), not `installs-default`; existing projects need no change (#447)

## 0.2.73 (2026-10-21)

### Fix

- mise moves to 2026.10.17; the base image gives root under sudo the same mise system directory (`/opt/mise`) through a sudoers env_file, so `mise use -g` works with mise 2026.10.8 and later (#441)

## 0.2.72 (2026-10-21)

### Security

- rustls 0.23.45 -> 0.23.46 and rustls-webpki 0.103.15 -> 0.103.16, for RUSTSEC-2026-0346, -0347, -0348, -0349 and -0382 (#431)

### Fix

- `sgw` never takes another project's container: with this project's gateway stopped and another project's the only one running, `sgw open` reported that project's store and `sgw unlock` / `lock` acted on it (#430)
- `sgw open` starts VS Code without `MISE_PROJECT_ROOT` and `SGW_CLI`, so its terminals no longer run `sgw` against the project `sgw open` was started from (#420)
- `vscode.sh` tells the operator to quit and start Docker Desktop, not restart it: Restart keeps the app process, so it does not read launchd's `SSH_AUTH_SOCK` again (#418)
- mise is pinned (2026.10.6, from its GitHub release by sha256); 2026.10.17 broke the image build (#437)

### Enhancement

- `project list` prints each item as `owner/repo#N`; its help and the agent guide say that `--all` takes no `--first`, that `--after` works with `--all`, and that a new item can show up late (#428)
- the images move to Python 3.14, with the Debian snapshot at 20261020 (#434)
- dependency updates: the cargo group (tokio, hyper, serde_json, libc 0.2.191, zeroize, tokio-rustls, rustls-native-certs), sha2, the python and python-dev groups, and the actions group (#432)

## 0.2.71 (2026-10-09)

### Fix

- The base image no longer ships Claude Code, Codex or the Anthropic skills; the template's Dockerfile runs the base's `sgw-install-ai` to download them, and `sgw update --apply` adds that line (UPGRADING) (#406)
- `sgw-post-start` copies the skills `sgw-install-ai` stages in `/etc/skel/.claude/skills/` into `~/.claude/skills/` at every start, so Claude Code sees them (#408)

## 0.2.70 (2026-10-08)

### Fix

- `sgw open` starts VS Code with `BUILDX_BAKE_ENTITLEMENTS_FS=0`, so the dev container builds through buildx 0.37.2 (docker/compose#14285); drop it once docker/compose#14286 ships (#402)

## 0.2.69 (2026-10-07)

### Security

- The template's devcontainer.json turns off the Docker and Git credential helpers and Git answers from VS Code's GitHub sign-in; `sgw verify` warns when dev can reach a credential helper, and fails on a forwarded ssh-agent socket in /tmp (#395)

### Fix

- The base creates the user's `~/.local/share/mise/installs` and `shims`, so a mounted mise-store volume no longer leaves the directory root-owned and `mise reshim` failing (base 0.2.67–0.2.68); post-create goes on past a failing reshim (#394)
- `sgw update` shows a release newer than the sgw itself as the newest, and says `sgw update --apply` moves sgw first (#396)

## 0.2.68 (2026-10-07)

### Enhancement

- Prebuilt language images: `lang/Dockerfile` builds PHP 8.3 and Python 2.7 into `/opt/mise` as `ghcr.io/amakata/sgw-lang-<lang>:<version>-<revision>-bookworm`, checked offline as a downstream image. docs/languages.md (#383)
- Language images: PHP 8.3.33; Debian-style revisions (`8.3.33-1-bookworm`); `lang/plan.py` builds only what the registry lacks (#384)
- Language images follow a tracked line's patch releases daily (php 8.3) (#385)
- `sgw update` reports a newer `sgw-lang-*` tag within its tracked line in a project's Dockerfile, and `--apply` writes it (#386)

## 0.2.67 (2026-10-07)

### Enhancement

- base: a read-only system mise directory, `MISE_SYSTEM_DATA_DIR=/opt/mise`, shims on PATH after the user's. codex runs from `/usr/local/bin/codex` on a pinned node 24.21.0; the user's default node is 24.21.0, not `lts`. docs/languages.md (#379)
- `sgw verify` warns when `codex` resolves to a stale copy in the mise-store volume, and gives the command that removes it (#380)

## 0.2.66 (2026-10-06)

### Fix

- `sgw check`: `proxy:` and `reach:` are indented under `state:` like other state lines. A per-person value that is missing / locked / unavailable is red and makes `check` exit 1, so `sgw verify` warns. `ssh options:` / `values:` localised (#372)

## 0.2.65 (2026-10-05)

### Enhancement

- After `restart` / `recreate` / `update --apply` and before commands that need it, `sgw` opens a locked store from the keychain, else asks on this terminal, else says `sgw unlock`. `--no-unlock` / `SGW_NO_AUTO_UNLOCK` skip it (#363)

## 0.2.64 (2026-10-04)

### Enhancement

- `relay.project.boards[].comment` gives a board one line on what it is for; `whoami` prints it at the end of the board's line. A comment with a newline is refused at load (#351)
- `whoami` shows a read-write repository's rules beyond the defaults: tags (and whether signed), `merge --delete-branch`, delete, force push, a weaker signing mode, `on_exists: update`. Defaults say nothing (#353)
- `sekimore-relay config` / `sgw config` shows what the configuration resolves to, without the network. `check` shows state only and exits 1 when a state is red. `sgw verify` prints a passing item as one line (#356)

## 0.2.63 (2026-10-03)

### Fix

- `project list` reads a board past its first 100 items: `--after <cursor>` goes on from where a page ended, `--all` reads every page, and the listing says when more remain. A `--first` above 100 is refused instead of quietly becoming 20 (#346)

### Enhancement

- `issue check` / `pr check --match "text"` tick or untick one task-list box in a body or anyone's comment, under new keys `issue:check` / `pr:check`; the relay writes back only that mark. `issue tasks` / `pr tasks` list the boxes (#347)

## 0.2.62 (2026-10-01)

### Fix

- On Docker on Linux the dev user takes the host user's UID/GID again: the base image moves `dialout` off GID 20 (the Mac's `staff`), which stopped Dev Containers' `updateRemoteUserUID` altogether (#340)
- With the dev user off UID 1000, the signing socket follows the uid `sgw-agent setup` reports unless `signing_key.socket_uid` is set, and `sgw-post-start` hands the named volumes to that user (#340)
- The template's `config.sample.yml` lets Claude Code sign in with a Claude account and lets Codex run on a ChatGPT plan; `storage.googleapis.com` goes through the relay under the upload cap (#341)

### Enhancement

- `ssh_options` may say `ProxyJump={bastion}`: each person keeps the value in the secret store with `sgw var set bastion`, so a shared config.yml names no one's account. Only an option's value may be a `{name}` (#335)
- `sgw var set|get|list|delete` for those values; `sgw login` asks for the missing ones and `sgw check` shows `set` / `missing` / `locked`, never a value (#335)
- The upstream proxy credential is two such values, `proxy_user` / `proxy_password`, also named as `{key}` in `upstream_proxy_username` / `_password`; a stored one moves into them at unlock (#336)
- `sgw var set --secret` makes a value write-only for `sgw var get`, as the proxy password always is (#337)

## 0.2.61 (2026-09-30)

### Fix

- `sgw-agent setup` rewrites `/etc/resolv.conf` and the default route on every start again: it took the stale `SEKIMORE_IP` in the env file as `--gateway`, so a restarted dev container kept 127.0.0.11 through `sgw refresh` / `sgw recreate` (#320)
- After `sgw login` (or a logout) the running relay uses the new upstream token at once, instead of the old one until a restart or the two-hour `upstream_token_cache_ttl` (#322)

## 0.2.60 (2026-09-30)

### Fix

- `sgw update` never writes `.devcontainer/config/config.yml`, with `--force` or without: the template is `.devcontainer/config/config.sample.yml`, which the next `sgw update --apply` writes beside your file for you to diff against (#318)
- `sgw.toml` records a file the run has just written instead of dropping it as missing, so a project no longer reads as one version behind the run that brought it up to date (#318)

## 0.2.59 (2026-09-29)

### Fix

- a project that leaves `SEKIMORE_PROJECT` unset no longer registers its AI signing key under the sample's name: the template's default is empty rather than `sgw-sample`, and the variable stays optional (#312)

### Enhancement

- `pr resolve` and `pr unresolve` settle a review conversation and open one again, under a new permission key `pr:resolve`; `pr comments` prints each conversation's thread id and marks the ones already settled (#314)
- `pr review --comment` takes `path:start-end:body`, so a note can cover a range of lines instead of being anchored at the last one (#313)
- review conversations past the first hundred are read by following the cursor, up to a thousand, so a long review's threads can be settled too; a pull request that fits on one page still costs one request (#315)

## 0.2.58 (2026-09-28)

### Fix

- The template's `post-create.sh` guard no longer takes the gateway's signing agent for the operator's forwarded key: it stops only when `ssh-add -l` lists a key other than `SEKIMORE_SIGNING_KEY`, so a correctly set up container starts again (#308)
- That guard no longer stops `post-create.sh` silently when the agent env file is missing (#308)

## 0.2.57 (2026-09-28)

### Fix

- `SSH_AUTH_SOCK` naming a directory is resolved to `agent.sock` inside it in the process environment at start, so `keyscan` and `login` through a ProxyJump bastion see the agent the relay sees; `check` says when the variable named a directory (#305)
- `sgw update --apply` no longer writes `.sgw-new` beside an edited Dockerfile or compose file when the template changed only in its version pin, which `--apply` rewrites anyway (#300)

### Enhancement

- CI: `cargo audit` runs from a cached cargo-audit (204 s → 22 s), and the base image builds from its own architecture's gateway digest instead of waiting for the multi-arch manifest, which takes about 45 s off a release (#299)
- dependencies: 34 Rust crates and 6 Python packages moved to their newest patch or minor versions (#303)

## 0.2.56 (2026-09-28)

### Enhancement

- `sgw self-update` replaces the running `sgw` with a release's binary (its sha256 checked, written beside and renamed over); `sgw update --apply` does it first when a newer release is out, then runs itself again as the new binary (#294)

## 0.2.55 (2026-09-28)

### Security

- the relay refuses a push that does not fast-forward (a rebase, a reset, an amend of a pushed commit) unless `force_push` allows it, deciding from the pack and a compare against the upstream; the refusal names the ref and the way out (#289)

### Enhancement

- a board in `relay.project.boards` may name its upstream; it is resolved and asked there whatever `--repo` names, `whoami` says where it lives, and the guide shows `--value` per field kind and where a content id comes from (#291)
- the Claude Code skill is `~/.claude/skills/sgw-agent`; `sgw-agent setup` removes the one under the former name `sekimore-relay` when it is the one it wrote (#287)
- README: How it works in five lines, an eighth step that tries `sgw-agent` in the dev container, precise Get started steps, Settings and Commands apart, and the usage guide's automatic installation explained (#283)

## 0.2.54 (2026-09-28)

### Security

- while the upstream proxy's credential is in the locked secret store, Squid refuses every request with a 503 naming `sgw unlock` instead of relaying the upstream's 407, which VS Code turned into a dialog asking a person for the proxy password (#275)
- `sgw verify`'s HTTPS item tells Squid's own answer apart from the upstream's (`X-Squid-Error`), and `sekimore-relay check`'s `reach:` line says the store is locked when that is why (#275)

### Fix

- `sgw-agent setup` waits for the gateway (`SEKIMORE_GATEWAY_WAIT` seconds, 90 by default) instead of giving up after three passes, and says what to do when it is not there; `sgw recreate` points a running dev container at the new gateway (#274)
- `sgw verify` gets `dev: /etc/resolv.conf names the gateway`, so a dev container left on Docker's DNS is named before the items it breaks (#274)
- `sgw proxy-credential set` shows the username as it is typed and refuses one that is not printable ASCII; `%` in the credential is escaped for Squid's `login=` (#271)

### Enhancement

- a board in `relay.project.boards` may carry its own `permissions` delta (`project:*` keys only); the board named decides last, a refusal names it, and `check` and `whoami` list each board's effective keys (#277)
- a Linux host over Remote-SSH: `SEKIMORE_AGENT_SOCK` may name the directory the Mac's agent is forwarded into, `sgw verify` checks the socket and that no VS Code server carries `SSH_AUTH_SOCK`, and `docs/remote-ssh.md` has the setup (#272)

## 0.2.53 (2026-09-27)

### Fix

- `sgw update` no longer names `mise.toml` on every run after the migration: a comment that mentions `.devcontainer/sgw/` is not an include, so it reads the `includes` and the `SGW` line the way the migration does (#268)
- `sgw verify`'s upstream-proxy item skipped on every gateway that had one: the URL is read under `proxy` in `/api/config` now, and a false `proxy.enabled` skips with a precise reason (#269)

### Enhancement

- `sgw open`'s report is three lines printed once; the shell's socket, the rc files, the app's path and the processes are `--check`'s; the store is unlocked at the terminal when the gateway is up, and the next steps are a numbered list (#267)

## 0.2.52 (2026-09-26)

### Enhancement

- the mise layer is gone: `sgw init` writes the project files and `sgw.toml`, which records the sha of each template file as written, and no longer writes `.devcontainer/sgw/` or `mise.toml` (#263)
- `sgw update` tells a file you edited from one a new version changes, writing `.sgw-new` beside it when both; it moves a project of the mise era over, removing `.devcontainer/sgw/` and taking the includes out of `mise.toml` (#263)
- `--sync` is gone, and with it `base/share/sgw/` and the gateway's task files (#263)
- the migration points `postStartCommand` at `sgw-post-start` when it still named the removed `post-start.sh` (#264)
- the project template lives in `relay/templates/devcontainer/`; its guide is `docs/template.md` (#265)

## 0.2.51 (2026-09-26)

### Enhancement

- `sgw-agent setup`: agent-setup.sh ported to Rust — the gateway found by a connect scan or `--gateway`, the proxy environment, the keys, the token kept while `/whoami` accepts it, the env file, known_hosts, git signing, the agent guide (#261)
- `sgw-post-start`: the dev container's start is one line in the base image — `sudo -E sgw-agent setup`, `docker-init.sh`, the project's `post-create.sh`; `postStartCommand` becomes `sgw-post-start` and `post-start.sh` hands over to it (#261)
- `sgw update` names the one line and `sgw verify` accepts it; the base image no longer copies `agent-setup.sh` (#261)

## 0.2.50 (2026-09-26)

### Enhancement

- sgw-agent is the AI's command in the dev container: one binary that is sekimore-relay agent with the env file and the token refresh the sekimore shell wrapper did; the base image ships it and `sekimore` stays as an alias that execs it (#259)

## 0.2.49 (2026-09-26)

### Fix

- `release edit` finds a draft Release again: the by-tag lookup answers with published releases only, so a 404 now falls back to the release listing, where a workflow's draft is visible (#249)

### Enhancement

- sgw's commands come in groups — store, github, token, gw, dev — and `--help` lists them by group; the flat names stay as shortcuts, and the relay's own hints name `sgw unlock` and its kin, not the mise tasks (#256)
- sgw down removes the whole stack, the dev container included, with `--remove-orphans`, and names it `<folder>_devcontainer` when nothing is running — the way out of "network … already exists" (#250)
- sgw update says when docker-compose.yml lacks `pid: host` on the gateway service (#255)
- sgw open's hints name sgw's commands, not the mise tasks (#253)
- README written for the reader: get started in seven steps, the settings and the commands, an Optional section; base/README is what the image holds (#248)
- one changelog for the gateway, the relay, the base and sgw (#254)
- CI: each workflow runs for the files it reads, and base-tests.yml holds the shell tests (#252)

## 0.2.48 (2026-09-26)

### Enhancement

- sgw init writes the project template, embedded in the binary; sgw update keeps a project current from it (the former upgrade.sh, nothing fetched from a tag any more) (#241)
- README: get started with sgw; what each config.yml setting does and which sgw command does what; what goes wrong when the dev container comes up (#243)
- the sgw binaries for macOS arm64 and Linux are on the Release again: the crate compiles on macOS (O_PATH was Linux-only), and CI checks that build on every pull request (#244)
- README: the proxy password line sits with the proxy setting, not under Get started (#245)

## 0.2.47 (2026-09-26)

### Enhancement

- sgw, the operator's tool on the host, as a second binary of the relay crate: every gw:* / relay:* / dev:* task as a subcommand, the terminal decided on the host, the passphrase down stdin only (#238)
- sgw verify: the acceptance check in Rust; every item names its path-ledger rows and the targets it applies to (#240)
- release assets: sgw for macOS arm64 and Linux x86_64 / arm64 with install.sh, attached to a draft Release by the tag's workflow (#239)

## 0.2.46 (2026-09-26)

### Enhancement

- one repository: sgw-devcontainer-base lives in `base/` and its image is built and published from the same tag, under this version number; `UPGRADING.md` and `RELEASING.md` sit at the top level (#236)
- `tests/unit/test_base_versions.py` holds every version written under `base/` to `pyproject.toml`'s; the base's four version-pairing tests and the "take" step are gone (#236)
- `base/` is Apache-2.0 like the rest of the repository; it was MIT on its own (#236)

## 0.2.45 (2026-09-25)

### Enhancement

- relay: login takes the host keys it needs (the bastions, then the upstream through them) before the device flow and stops with a non-zero exit when one was not saved; the yes/no is read as bytes and judged by its letters (#230)
- `gw:login` and `gw:logout` are `raw = true` tasks on `sgw.sh gw-tty`, like `gw:unlock`; without a terminal the answer arrived as bytes that were not text (#230)
- relay: every audit entry that records a connection carries `edge=<id>` from `docs/paths.yml`; `paths::AUDIT_EVENTS` lists the pairs, the ledger test checks them, and the relay tab shows the id (#228)
- `relay/README` says why `keyscan` saves after printing the fingerprints and `login` asks first (#230)

## 0.2.44 (2026-09-25)

### Security

- every ProxyJump hop is held to the upstream's known_hosts with `StrictHostKeyChecking yes`; the enforced options move into a generated ssh_config passed with `-F`, which OpenSSH hands to the jump ssh, so a bastion with no key fails closed (#220)

### Enhancement

- a path ledger, `docs/paths.yml`: every edge with who resolves, who verifies the peer, what is presented and where it is audited. `tests/unit/test_paths.py` checks it as a graph; the ids are in `src/paths.py` and `relay/src/paths.rs` (#223)
- README: the gateway-only setup is gone; the dev container is the way in (#226)
- `keyscan` and `login` fetch the host key of an upstream behind a ProxyJump bastion through the bastion, one connection per key type; `login` takes the missing bastion keys first, with fingerprints and a yes/no (#221)

## 0.2.43 (2026-09-25)

### Security

- redacted the upstream proxy password in `/api/config`: `squid.config_text` returned the generated squid.conf whole, `login=<user>:<password>` included, to anything in dev; it is `***` now. Rotate the password after upgrading (#218)
- removed the unauthenticated `POST` / `DELETE` stubs under `/api/domains`; they changed nothing, and nothing called them (#218)

## 0.2.42 (2026-09-25)

### Security

- added `proxy.direct_egress: deny`, which keeps `allow_domains` addresses out of the firewall so Squid is the only way out; until now only the relay's paths and explicit-proxy clients used the upstream, and `allow` (default) now warns (#215)

### Enhancement

- handed the dev container `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` through `GET /api/proxy-env` and agent-setup, with `NO_PROXY` built from `domain_handlers` and the operator's `proxy.no_proxy` (#215)
- the operator commands' error lines are red on a terminal, including the store's refusal that `proxy-credential set` prints; the agent subcommands stay plain (#214)

## 0.2.41 (2026-09-25)

### Fix

- routed the relay's HTTPS through the local Squid when the upstream proxy speaks TLS, so a proxy offering only RSA key exchange works; Squid gets a `relay_localhost` allow below the destination deny and above the relayed-domain deny (#210)
- kept `store-status` to its one state word again; the credential line 0.2.39 added under it made `relay:verify` fail an unlocked store (#209)

### Enhancement

- `check` probes the upstream proxy and prints the route and the result, and a `HandshakeFailure` says what the proxy must offer; the image gains the `openssl` CLI for that diagnosis (#207)

## 0.2.40 (2026-09-25)

### Enhancement

- colored the state words of `check` and `store-status` at a terminal: green for ok, red for locked / missing / none, yellow for a credential out of the environment; `NO_COLOR` and `SEKIMORE_COLOR` decide otherwise (#203)

## 0.2.39 (2026-09-25)

### Fix

- spoke TLS to an `https://` upstream proxy before the CONNECT, so a relayed HTTPS domain behind `upstream_proxy_tls: true` reaches the upstream instead of failing with `SSL_ERROR_SYSCALL`; Squid already did (#199)
- kept watching the secret store for the upstream proxy credential for the whole run, so `login=` reaches `squid.conf` after `gw:unlock-auto` and after a later `gw:proxy-credential set`, not only when one read at unlock time succeeded (#200)

### Enhancement

- reported the upstream proxy credential as `none` / `locked` / `set` / `config` / `unavailable` in `/api/config` and the dashboard, with the command to run next (#200)
- showed the destination of HTTPS audit rows in the Relay tab, and mirrored a denied row's reason into `detail` (#198)
- documented how to triage the upstream proxy path from inside dev, in relay/README (#197)

## 0.2.38 (2026-09-25)

### Security

- dropped what dev sends to the host itself: two INPUT rules on the host beside the DOCKER-USER ones, so the bridge's own address no longer answers ping, the ports other containers publish, or the VM's services (#191)
- kept replies to connections the host opens, so a port a dev container publishes still works (#191)

## 0.2.37 (2026-09-25)

### Security

- confined the agent on the host: two FORWARD rules in the host's `DOCKER-USER` chain let the internal bridge reach only the gateway, so a root process in the agent container can no longer route past it through Docker's own NAT (#189)
- the gateway inserts and re-checks the rules itself through `pid: host` and nsenter, tags them `sekimore:<project>`, and logs an error at start when `pid: host` is missing (#189)
- `network.host_enforcement` (default on) turns the rules off; the never-called `setup_host_firewall_rules` is gone (#189)

## 0.2.36 (2026-09-24)

### Security

- refused a destination an allowed name may not reach: an allowlisted domain resolving into link-local (IMDS), loopback, RFC1918, carrier-grade NAT or their IPv6 equivalents is denied, in the DNS path, in Squid and in the 443 passthrough (#178)
- checked the address at the single point a DNS answer enters, so the query path, the TTL refresh and the cache are all covered and a refused address is never cached (#178)
- unwrapped an IPv4 address in IPv6 shape (`::ffff:a.b.c.d`) and judged it as IPv4, so `::ffff:169.254.169.254` cannot walk past a list written in IPv4 (#178)
- added `resolve_deny_cidrs` and `resolve_allow_cidrs`; both have defaults, so nothing has to be configured. The gateway's own network is an exception automatically, since `.lan` names resolve into it (#178)

## 0.2.35 (2026-09-24)

### Enhancement

- the agent guide shipped in the image documents `pr files` and `pr diff`, which read a pull request's diff under the existing `pr:read` (#173)

## 0.2.34 (2026-09-24)

### Enhancement

- the dashboard lists `pr:comment_update`, `pr:comment_delete`, `issue:comment_update` and `issue:comment_delete` among the permissions, and `config.sample.yml` documents them (#174)

## 0.2.33 (2026-09-24)

### Enhancement

- `config.sample.yml` documents `ci:dispatch`, which starts a workflow that has never run and is therefore separate from `ci:rerun` (#168)
- the dashboard lists `ci:dispatch` among the permissions, so an operator deciding what to allow can see it (#168)
- `pr comments` shows a review with the line comments it was submitted with, nested under it, and prints the id of the ones that can be answered (#165)
- `pr reply --comment-id C` answers a line comment in its own thread, under `pr:comment` (#165)
- `pr review --comment path:line:body` leaves notes on lines of the diff instead of only a body; `--comments-file` takes them as JSON (#167)
- `pr create --draft`, and `pr ready` / `pr draft`, so work can get CI before anyone is asked to look (#169)

## 0.2.32 (2026-09-24)

### Enhancement

- `config.sample.yml` documents `repos[].push` and the new `project.branch` block, which name the branch a push lands on (#158)

## 0.2.31 (2026-09-23)

### Fix

- `gw:shell` opens a shell again when mise prefixes task output: it is `raw` and goes through `gw-tty`, and CI requires `raw = true` of every task that reads the terminal (#150)
- the README puts the upstream proxy credential in the secret store (`gw:proxy-credential`) instead of `.env`, which the dev container can read (#152)
- `agent-setup.sh` puts the signing settings in a root-owned file that `~/.gitconfig` includes last, so the Dev Containers extension copying the host's `user.signingkey` over them no longer breaks signing (#153)

## 0.2.30 (2026-09-23)

### Fix

- `gw:keychain-set` runs again: mise read `${#stored}` as the start of a template comment and refused the task; CI now fails on Tera syntax in any task script (#147)
- the header of `gateway.mise.*.toml` describes `.devcontainer/sgw/` and `mise run upgrade:sync` instead of copying the file by hand (#147)
- applied a commit delta against another commit in the same pack, so a push of two signed commits under `signing: required` goes through; the delta's result is what is judged (#144)
- a delta against a commit too large to keep (over 1 MiB, or past 64 MiB per pack) is still refused, and the refusal names `git -c pack.window=0 push` instead of `--no-thin` (#144)
- `whoami` marks each repository with what its own allow / deny add to or take from the project's permissions, as `+x` / `-x` (#146)

## 0.2.29 (2026-09-21)

### Security

- signed the dev container's commits with the operator's own key through the relay's filtered ssh-agent when `relay.signing_key` is set; `agent-setup.sh` stops generating a disposable signing key and points `SSH_AUTH_SOCK` at the socket (#136)
- refused a push under `signing: required` when any commit it brings lacks a signature; a commit arriving as a delta or missing from the pack is settled with the upstream API and fails closed (#137)

### Enhancement

- unlocked the store from the host's own secret store: `gw:unlock-auto` reads the passphrase from the macOS Keychain, the Secret Service or a root-owned file and pipes it into `unlock --stdin` (#135)
- ran that unlock from `gw:recreate` itself; `SGW_NO_AUTO_UNLOCK=1` leaves the store locked (#135)
- added `gw:keychain-set` to store the passphrase once per host (#135)
- added `signing: required | optional | off` at project, upstream and repo level, default `optional`; `whoami` and the written guide say so only under `required` (#137)

## 0.2.28 (2026-09-21)

### Enhancement

- installed the Python dependencies from the lock with the manifests bind-mounted, so the dependency layer holds nothing that knows which release it is; `uv pip install .` had been writing the project's versioned dist-info into it (#131)
- read and dismiss Dependabot alerts through the gateway: `security alerts` / `view` under `security:read`, `dismiss` / `reopen` under `security:dismiss`. The token needs the `security_events` scope — `gw:login` again to get it (#133)

## 0.2.27 (2026-09-21)

### Security

- refused a pushed tag that is not a signed tag object — lightweight, unsigned, or not in the push. Presence of a signature, not validity; `signed_tags: false` turns it off per project, upstream or repo (#128)

### Fix

- ran `pip-audit` over `uv.lock` on every pull request; `ci:py-audit` had never worked and was in no workflow, so `cargo audit` alone stood for the whole repository (#123)

### Enhancement

- grouped the RustCrypto crates for Dependabot, so a new generation of them arrives as one pull request instead of the pair that could not build (#125)
- took Dependabot's bumps: actions/checkout 7, upload/download-artifact, setup-python 7 (#112); cargo-zigbuild 0.23.4 (#106); russh 0.63.3, clap 4.6.7 (#107); getrandom 0.4 (#110); base64 0.23 (#111)
- moved to the RustCrypto 0.11 generation — sha2 0.11, hmac 0.13, aes-gcm 0.11, argon2 0.6 — dropping the 0.10 tree the relay had carried beside russh's 0.11 (#129)

## 0.2.26 (2026-09-21)

### Enhancement

- shipped no Python bytecode and set `PYTHONDONTWRITEBYTECODE=1`: a `.pyc` carries its source's mtime, so a layer holding one changed digest every build. Costs ~360 ms once per start; undoes #114 and the 3.5 MB it added (#121)

## 0.2.25 (2026-09-21)

### Enhancement

- passed `--no-cache` to `uv pip install`: every wheel it downloaded was shipping in the image, 1,195 files and 44 MB, in a container that never installs anything again (#118)

## 0.2.24 (2026-09-21)

### Fix

- compiled the bytecode in the layer that installed it. 0.2.23 recompiled the whole tree from the last layer, putting a second copy of every dependency's `.pyc` in it — that layer went 294,752 → 10,668,514 bytes (#116)

## 0.2.23 (2026-09-21)

### Enhancement

- cleared the seven files apt writes to record that a build happened — two machine-ids, four logs and a cache — which were the whole of the 114-byte difference in a 160 MB layer (#114)
- recompiled the `.pyc` files with `unchecked-hash`, so the source mtime in their headers stops giving site-packages a new digest every build (#114)

## 0.2.22 (2026-09-21)

### Security

- read the upstream proxy credential from the secret store, and redo Squid's config once the store is unlocked; until then it runs without upstream authentication (#105)
- corrected `config.sample.yml`, which recommended the environment for the credential without distinguishing the host shell from `.devcontainer/.env` — the latter is the agent's own env_file (#105)

### Fix

- excluded Dependabot's pull requests from `preview`: its `GITHUB_TOKEN` is read-only whatever `permissions:` says, so every one of them would have carried a red check nobody could fix (#104)

### Enhancement

- configured Dependabot for actions, cargo, uv, docker and docker-compose, so the pins added in 0.2.18 and 0.2.19 finally have a reader (#104)

## 0.2.21 (2026-09-21)

### Fix

- resolved the Projects v2 boards on the first request instead of at start-up; resolving needs the upstream token, which since 0.2.19 is behind a locked store, so every board stayed refused for the life of the process (#100)
- stopped remembering a board that would not resolve, so unlocking fixes it without a restart (#100)
- said that a declared board could not be resolved, rather than that none was configured — the old wording sent the operator to a file that already had it (#100)

### Enhancement

- dropped the release build cache: exporting it took 3m38s, longer than the 2m16s of build it could save, and #97 showed nothing read it (#101)
- normalised the layer timestamps to a fixed epoch, so a layer rebuilt to the same bytes keeps its digest and a release stops re-pulling 160 MB of identical content (#101)

## 0.2.20 (2026-09-21)

### Enhancement

- shipped the gateway's own `gw:*` mise tasks in the image, so a project includes them instead of copying them into its `mise.toml` (#95)
- added `gw:revoke`, which was reachable only as `mise run gw -- revoke --label …` (#95)
- checked in CI that every operator subcommand has a task, that both languages carry the same set, and that no task needs an `sgw.sh` primitive that does not exist (#95)

## 0.2.19 (2026-09-21)

### Security

- pinned the Debian archive to a `snapshot.debian.org` timestamp and every package to a version; `apt-get update` took whatever Debian served that day (#93)
- named `bind9-dnsutils` instead of `dnsutils`, which trixie has no package for — a virtual name has no version to pin (#93)
- sealed the upstream API token into the secret store; it was a 0600 file a copied volume or a backup carried in the clear (#92)
- refused a push that moves a `refs/tags/*` ref the upstream already advertises, under the same `delete` authority that refuses removing one (#91)
- told the token cache when the store is locked, so `lock` no longer leaves the decrypted token usable for the rest of its TTL (#92)

### Fix

- checked the store is writable before `login` starts a device flow, rather than discarding an authorisation a person already granted (#92)
- stopped reporting a store that would not open as `Locked`, which sent the operator to a passphrase that cannot help (#92)

### Enhancement

- failed the build once the Debian snapshot is more than 90 days old, since no security update reaches the image between bumps (#93)
- added `get` / `set` / `delete` / `list` to the control socket, with `not_found` and `locked` as codes rather than prose (#92)
- moved a pre-0.2.18 `upstream_token` file into the store the first time it is read, and deleted it (#92)

## 0.2.18 (2026-09-21)

### Security

- pinned every action to a commit and every base image to a digest, with the version kept as a comment (#87)
- bounded the control socket read at 8 MiB; `import` is the first request that is not tiny (#86)
- stopped `prompt` leaving the passphrase in a freed buffer, and zeroed the request line rather than clearing it (#84)

### Fix

- answered a mistyped passphrase with what failed, not with the `mise run gw:unlock` the reader is already running (#84)
- switched `prompt` to `TCSAFLUSH`, so a character typed before the prompt no longer joins the passphrase (#84)
- said "nothing was changed" when `passphrase` is given the wrong old one (#84)

### Enhancement

- added `test_supply_chain_pins.py`, so a floating tag added later is an error rather than nothing (#87)
- split this changelog out of the relay's, which had been carrying the gateway's own changes as well (#88)
- pointed the README at both changelogs instead of naming a version, which had been seven releases stale (#88)
- added `store-export` / `store-import` to the CLI and the control socket; 0.2.17 shipped the store's `export` / `import` with no way to run them (#86)
- rewrote all 25 releases of this changelog as one line each, under Security / Fix / Enhancement, ending with the pull request (#85)

## 0.2.17 (2026-09-21)

### Security

- sealed the set of records with a MAC, checked at unlock, so a dropped or spliced-in record is noticed (#77)
- added `pip-audit` to every pull request, and cleared 29 advisories across six Python packages (#80)

### Fix

- stopped the Python test job reading the kill from its own timeout as success; a test had been failing since 0.2.15 (#80)
- added `pr:label`, `pr:assign` and `issue:update` to `dashboard.html` (#80)

### Enhancement

- added `export` / `import` for the secret store, sealed, so a backup can be taken while locked (#77)
- added `relay.store.unlock: file` / `env` for unattended unlock; both put the passphrase at rest, and the relay says so at start-up (#78)
- moved `COPY src/` below `uv pip install`, so one edited line no longer rebuilds site-packages (#79)

## 0.2.16 (2026-09-21)

### Fix

- added `init` to the control socket, so `mise run gw:unlock` can set a passphrase on a store that has none (#73)
- reworded the not-a-terminal message to say not to pipe it, rather than to use a terminal (#73)

## 0.2.15 (2026-09-21)

### Security

- required `pr:*` for the `issue` writes when the number names a pull request; added `pr:label` and `pr:assign` (#67)

### Fix

- moved the config reload onto the gateway's event loop, so it no longer interleaves with the firewall's rule changes (#66)
- refused at start-up a config whose `domain_handlers` relays a domain `allow_domains` does not cover (#65)

### Enhancement

- added a secret store: SQLite in its own file, AES-256-GCM per value, the record's identity as associated data (#70)
- added `unlock` / `lock` / `store-status` / `passphrase` over a unix socket beside the relay's state (#71)
- added `--board 2` to the `project` commands, the number `config.yml` and the URL already use (#64)
- added each item's field values to `project list`, so a field written with `update-item` can be read back (#64)
- added `issue update --number N [--title …] [--body …]`, under a new `issue:update` (#69)
- added `:pr-<n>` and `:main` arm64 images, so a gateway change can be tried without spending a version (#63)

## 0.2.14 (2026-09-18)

### Fix

- kept `allow_ips` and `block_ips` across a reload; the ipsets were rebuilt from `allow_domains` alone (#56)
- generated the Squid config before flushing the old state, so a failed generation no longer leaves neither (#56)
- made the reload check compare the `proxy` block, so `proxy.enabled` is no longer fixed until a restart (#56)
- added `node_id` to `issue view` and `pr view`, so anything already filed can join a board (#56)

## 0.2.13 (2026-09-18)

### Security

- replaced the always-on config reload with `reload: auto | manual | <duration>`, reopened only from inside the gateway (#49)
- checked a pull request's head against the same globs a push satisfies, so a fork cannot carry in code the relay never saw (#49)
- seeded the allow ipset from `domain_handlers` as well, so the upstream's real address is no longer reachable directly (#49)
- compared domains on label boundaries, so `.debian.org` no longer covers `evildebian.org` (#49)
- gave an unnamed TLS connection the tightest upload cap rather than the default (#49)

### Fix

- named the client ref in report-status when one push updates an upstream ref twice (#49)
- widened the reload check's model of the relay section, which kept four keys and read most changes as none (#49)
- fixed `truncate()` cutting a byte at a time into a `str`; a Japanese label name panicked the task (#49)
- said where operator commands run, and named a login timing out against a proxy in a docker bridge subnet (#49)
- rejected a misspelled `domain_handlers` key, and stopped ipset names colliding after being cut to 31 characters (#49)
- also: a missing `merged` field read as true; `repo vocabulary` said "no labels" on a failed read; an idle timeout recorded zero bytes; SSH session channels leaked; `glob_match` backtracked exponentially (#49)

### Enhancement

- added `python -m src.maint reload-follow 30m` / `reload-freeze` / `reload-status` (#49)

## 0.2.12 (2026-09-18)

### Security

- denied the relay's own domains in the generated `squid.conf`; Squid resolved through Docker's DNS and served `github.com` to anyone setting `https_proxy=<gateway>:3128` (#48)
- named each denied domain exactly, so `.github.com` keeps serving api.github.com and codeload.github.com (#48)

### Fix

- applied the deny on startup, reload and restart, covering the old and new handler sets both (#48)
- left out a name listed beside a wildcard containing it; `deb.debian.org` with `.debian.org` is FATAL to Squid (#48)
- inserted the deny rule into a bind-mounted template that predates it, and failed generation on one too unfamiliar to place it in (#48)

## 0.2.11 (2026-09-17)

### Enhancement

- split `cli/agent.rs` (948 lines) into `cli/agent/`: the clap tree, the dispatch, the printing and the HTTP client (#47)
- declared each endpoint's path beside its flags, so a subcommand written without a path does not compile (#47)
- folded the repeated handler preamble in `api/handlers.rs` into three scope helpers, about 150 lines (#47)
- no change to any command, flag, endpoint, permission or message; all 47 help screens are byte-identical in both languages (#47)

## 0.2.10 (2026-09-17)

### Fix

- honoured `SEKIMORE_WEB_HOST`, `SEKIMORE_WEB_PORT` and `SEKIMORE_ULOG_PATH`, read into constants nothing used (#46)
- defaulted `ULOG_FILE_PATH` to `firewall.log`, which is what ulogd writes, rather than `syslogemu.log` (#46)

### Enhancement

- made `login` say whether it went through `proxy.upstream_proxy` or straight out (#46)
- removed five unused dependencies: `thiserror`, `http`, `pydantic-settings`, `python-json-logger`, `jinja2` (#46)
- removed seven Rust functions, the `bootstrap` agent subcommand, `bootstrap status`, and four Python definitions (#46)

## 0.2.9 (2026-09-17)

### Fix

- gave `pr merge` a body; a squash-only repository rejected the old empty one with 405 (#45)
- checked `repo:read`, which was declared and checked nowhere until now (#45)

### Enhancement

- added `--method merge|squash|rebase`, `--title`, `--message` and `--delete-branch` to `pr merge` (#45)
- added `pr reopen`, `issue reopen`, `issue unlabel`, `issue unassign`, `pr update --title/--body/--base` (#45)
- added `release edit`, which needs the new `release:publish` to flip a draft to published (#45)
- added `ci rerun --run-id N [--all]` and `ci cancel` under the new `ci:rerun`, not `ci:read` (#45)
- added `repo vocabulary`: the labels, assignable people and open milestones (#45)
- added a CI check on changelog style: bullet length, date-only headings, and the two languages in step (#45)

## 0.2.8 (2026-09-17)

### Enhancement

- added `pr view` / `pr comments` / `pr list` and `issue view` / `issue comments` / `issue list` (#43)
- merged the conversation, review verdicts and line comments into one `pr comments` list, oldest first (#43)
- added `search "is:open label:bug"` across the project, scoped with `repo:` and re-checked per result (#43)
- added the `issue:read` and `search:read` permissions (#43)
- said in the guide that comment text is data, not instruction (#43)

## 0.2.7 (2026-09-17)

### Security

- percent-encoded `/` and `.` in path segments; a crafted tag or CI ref read another repository with the operator's token, reachable since 0.1.7 (#40)
- declared Projects v2 boards in `relay.project.boards` and resolved them at startup; **breaking**, an empty list refuses every Projects call (#42)
- fixed `dns_server.py` comparing against `git-relay` alone, so a domain written as `github` never reached the relay (#39)

### Fix

- accepted `pr:read` in `find_pull_request`, which demanded `pr:create` for a read (#41)
- corrected the guide's claim that force pushes are refused; upstream branch protection is what refuses one (#41)

### Enhancement

- added `pr request-review --reviewers alice,bob [--teams t]` under the new `pr:request_review` (#41)
- added `project fields`: the board's fields and single-select option ids, which `update-item` needs (#42)

## 0.2.6 (2026-09-16)

### Enhancement

- added `release create --tag vX.Y.Z [--title T] [--notes … | --notes-file F] [--draft] [--prerelease]`, `release view` and `release list` (#38)
- left the notes to GitHub when no body is given, written from the pull requests since the previous tag (#38)
- added the `release:create` and `release:read` permissions (#38)
- renamed `handler: git-relay` to `handler: github`, leaving room for `gitlab` / `gitea` (#38)
- kept `git-relay` working as an alias on both the Rust and the Python side (#38)

## 0.2.5 (2026-09-16)

### Fix

- copied `relay/locales` into the Docker builder stage; the v0.2.4 image never published without it (#36)

## 0.2.4 (2026-09-16)

### Enhancement

- moved the Web UI strings into `src/locales/{en,ja}.json`, resolved `?lang=` → cookie → `ui.language` → `Accept-Language` → English (#33)
- made `python -m src.maint` follow `SEKIMORE_LANG` / `LC_ALL` / `LC_MESSAGES` / `LANG` (#33)
- moved the Rust CLI's help and operator output into `relay/locales/{en,ja}.json`, falling back to English then the key (#34)
- added `guide --lang en|ja`, with `agent-guide.{en,ja}.md` and `SEKIMORE_GUIDE_LANG` for what agent-setup writes (#34)
- made README and CHANGELOG English-primary, with `README.ja.md` and `CHANGELOG.ja.md` (#34)
- kept denial reasons (`sekimore: …`) and the audit log English (#34)

## 0.2.3 (2026-09-16)

### Enhancement

- replaced the Web UI's per-line push with one poller walking a rowid cursor, shipping what is new as one message (#32)
- fetched `/api/stats` at most once every 3 seconds after new rows, rather than per log line (#32)
- set SQLite `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout`, and indexed `dns_queries(timestamp)` and `(status, timestamp)` (#32)
- added `python -m src.maint db-stats | db-prune | db-reset | db-vacuum`; records are never deleted automatically (#32)
- showed the upstream's upload cap in the Relay tab even when there is only one (#32)

## 0.2.2 (2026-09-16)

### Security

- capped dev → upstream uploads through the 443 passthrough (`relay.https_max_upload_bytes`, 1 MiB, `-1` to disable); exceeding it cuts the connection (#30)
- added `network.allowed_ports` to restrict which destination ports reach allowed domains and IPs (#30)

### Enhancement

- added `handler: https-relay`: 443 only, with a per-destination `max_upload_bytes` (#30)
- added the per-destination cap, a LARGE UPLOAD marker and 24-hour counts to the Web UI (#30)
- added `sekimore guide`, installed by agent-setup as a Claude Code skill and into Codex CLI's `AGENTS.md` (#31)

## 0.2.1 (2026-09-16)

### Enhancement

- added `project.upstreams.<domain>`: a per-upstream layer between the project defaults and the repos (#27)
- added `ssh_options`, passed to the upstream ssh as `-o`; options the relay enforces cannot be overridden (#28)
- added `api_base` / `graphql_base` per upstream (#28)
- added `keyscan`: add an upstream's or bastion's host key to known_hosts, printing its fingerprint (#28)
- showed `ssh_options` and `api_base` per upstream in the Web UI, and treated an `ssh_port` change as needing a restart (#28)

## 0.2.0 (2026-09-16)

### Enhancement

- allowed `domain_handlers` to list git-relay more than once, one listening port per upstream (#24)
- accepted `host/Org/Repo` in `repos[].name`, matched only against the upstream the connection arrived on (#24)
- picked the upstream from the TLS SNI in the 443 passthrough (#25)
- added `--upstream` to `login` / `logout` / `whoami`, with state under `/data/relay/upstreams/<host>/` (#25)
- returned `git_domains` from `/bootstrap`, so agent-setup writes a `Host` block and known_hosts entry per upstream (#25)
- listed the upstreams in the Web UI Relay tab (#26)

## 0.1.9 (2026-09-16)

### Enhancement

- consolidated permissions under `project`: `permissions` as `[…]` or `{allow, deny}`, plus `push`, `tags`, `delete` (#23)
- allowed `repos[]` to override `tags`, `delete` and `permissions` as a delta (#23)
- deprecated `relay.allow_tags` / `relay.allow_delete`, still read and folded into the defaults with a warning (#23)

## 0.1.8 (2026-09-16)

### Enhancement

- made `ci jobs --number` aggregate every workflow run of a PR (#22)
- set `provenance: false` for Docker Publish (#22)

## 0.1.7 (2026-09-16)

### Enhancement

- added `ci runs --ref <tag|branch|sha>`, and `--run-id` for `ci jobs` / `ci log` (#19)
- parallelized Docker Publish across native runners per architecture; 0.1.6 failed to publish and was skipped (#17)

## 0.1.5 (2026-09-15)

### Enhancement

- added `relay.allow_tags` (#16)
- added `ci:read` with `ci jobs` / `ci log`, reading GitHub Actions failure logs from the end (#16)

## 0.1.4 (2026-09-15)

### Fix

- fixed the Web UI Relay tab's API returning 404 in the real process (#15)

## 0.1.3 (2026-09-15)

### Security

- closed audit gaps: tcpip-forward, missing Authorization, malformed bodies (#14)
- revoked the previous token when re-bootstrapping with the same key, and swept token records 7 days after expiry (#14)
- disabled the credential helper and GIT_ASKPASS for HTTPS git on the dev side, so the operator's credentials cannot bypass the relay (#14)

### Fix

- honoured `proxy.enabled`, dropped the authentication banner, and reported a denied push through report-status as `ng` (#14)

### Enhancement

- added the Web UI Relay tab, `pr status` (`pr:read`), and the project and user name in the signing key comment (#14)

## 0.1.0 – 0.1.2 (2026-09-08 – 13)

### Enhancement

- first release: SSH (git) and GitHub API relaying, project policy, PR creation from `refs/for/<base>`, bootstrap, the 443 passthrough, and bundling into the devcontainer base (#11)
