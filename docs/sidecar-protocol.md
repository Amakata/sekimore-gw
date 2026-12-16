# The command sidecar protocol

For people writing a **command sidecar**: a small service that gives the agent commands of its own
(`sgw-agent notes note add …`), checked and audited by the gateway. sekimore-gw 0.3.0 and later.

> **Experimental in 0.3.** The permission names a sidecar declares may still change in 0.3.x
> (Issue #412). The wire format is versioned ([Protocol version](#protocol-version)): a gateway
> refuses a sidecar whose version it does not speak, and says which side to update. A sidecar
> built outside this repository is not supported until #412 is settled.
>
> What 0.3.0 does promise: a 0.2 project's `config.yml` and the `sgw` / `sgw-agent` commands 0.2
> had keep working ([UPGRADING](../UPGRADING.md#from-02-to-03) lists the exceptions).

A working example is [examples/sidecar-template](../examples/sidecar-template/) (Go, standard
library only). The protocol does not depend on the language: anything that serves HTTP on a Unix
socket and reads and writes JSON can be a sidecar.

## Two kinds of sidecar

| | Forge relay | Command sidecar |
|---|---|---|
| Name under `relay.sidecars` | a known forge: `github` | any other name: `notes`, `s3`, … |
| Serves | the gateway's own operations (`pr create`, …) | commands it declares itself |
| Resources | the gateway's (`pr`, `issue`, …) | its own (`notes`), never the gateway's |
| Endpoints | `GET /describe`, `POST /call`, `/query`, `/open-pr` | `GET /describe`, `POST /command` |
| Written by | this project | anyone |

This document is about command sidecars. One part of the forge relay's reply is described here
too, because it changes what a sidecar may leave to the gateway:
[an answer on another host](#forge-relays-an-answer-on-another-host).

## How a call travels

```
agent ── POST /x/notes/note/add ──▶ gateway ── POST /command ──▶ sidecar
         {"args": {...}}            1. finds the command        (Unix socket)
                                    2. checks the permission
                                    3. checks the arguments
                                    4. adds the credentials
                                    5. audits the reply's calls
```

The sidecar decides nothing. What reaches it is already allowed.

## Transport

- HTTP/1.1 over a Unix socket. JSON bodies (`Content-Type: application/json`).
- One request per connection is enough. The gateway opens a new connection for each exchange.
- The socket lives on a volume that the gateway and the sidecar share, and the dev container does
  not mount (`sekimore-sidecars:/run/sekimore-sidecars` in the template's compose file; a plugin
  sgw runs has a volume of its own, `/run/sekimore-plugins/<name>/`, [below](#built-in-sidecars)).
- The sidecar creates the socket: remove a stale one, bind, `chmod 0660`.
- Answer every request you understand with **HTTP 200**. A non-2xx status means "the sidecar is
  broken": the agent gets 503 and the audit gets `sidecar_unavailable`. Report a failed command
  in the `error` field instead (below), and one you do not have in `unsupported`.

## Protocol version

The gateway and the sidecar agree on a version before the first call.

1. Every request from the gateway carries two headers:

   | Header | Value |
   |---|---|
   | `Sekimore-Protocol` | The versions the gateway speaks, comma-separated: `1` |
   | `Sekimore-Features` | The optional features the gateway offers, comma-separated: `targets` ([Targets](#targets)), `rule` ([Rules](#rules-post-rule)) |
   | `Sekimore-Resources` | A command sidecar's `relay.sidecars.<name>.resources`, comma-separated (#743). A plugin describes itself with them ([Several instances](#several-instances)); any other sidecar may ignore it |

2. `GET /describe` answers `protocol`: the one version, of those listed, the sidecar speaks for
   this gateway (the highest both speak), and `features`: the optional features it has.
3. The gateway connects a sidecar only when `protocol` is one it speaks. Otherwise every call
   answers 503, audited as `sidecar_refused`, with both versions and what to update:

   ```
   the sidecar (notes 0.9.0) speaks protocol 2, and this gateway (sekimore-gw 0.3.x) speaks
   protocol 1; update the gateway (sgw update, then sgw recreate), or use a notes sidecar that
   speaks protocol 1
   ```

   A describe without `protocol` is from before versions were negotiated (0.3.0, 0.3.1). It is
   connected as that protocol ([below](#compatibility-rule)).

`name`, `version`, `protocol` and `features` keep their meaning in every version: the gateway reads
them first, so a sidecar of another version is told so rather than "not readable".

| Protocol | Gateway | Changes |
|---|---|---|
| 1 | 0.3.2 | This document |

### Compatibility rule

**No `protocol`** — a sidecar of 0.3.0 or 0.3.1. Connected as it was, without optional features
(its `features` are not read); the gateway logs one line asking to update it. A forge relay sidecar
of that age refuses a newer query with its own parse error, and the gateway refuses what needed
the answer (503, never done unchecked). Write `protocol` in a new sidecar.

**No version change** — either side may add, and the other ignores what it does not know:

- an optional field in any request, reply or describe. Unknown fields are ignored, never refused;
- an optional feature name. Unknown names are ignored;
- a forge relay query or operation. A sidecar that does not have it answers `unsupported`.

**A version change** — the gateway speaks old and new for a while, and drops the old later:

- removing or renaming a field, or changing its type or meaning;
- making an optional field required;
- a new endpoint, or a request field a check depends on, unless a feature announces it. A sidecar
  that ignores such a field would act unchecked; it is used only when the sidecar lists its
  feature;
- anything that changes what the gateway checks before a call.

### Unsupported

A sidecar answers what it does not have with `unsupported`, in place of a result, in a 200 reply:

```json
{"unsupported": "the query merge_target", "calls": []}
```

The value says what is missing, in a few words. The gateway takes `unsupported` as a refusal:
what needed the answer is **not done**, never done unchecked. The agent gets 501 with what to
update, and the describe is read again on the next call. Use `error` for a failure (the service
said no); use `unsupported` for what this build cannot do at all.

## `GET /describe`

Who the sidecar is and what it offers.

```json
{
  "name": "notes",
  "version": "0.1.0",
  "protocol": 1,
  "resources": ["notes"],
  "about": "Short notes kept for this project",
  "guide": "## notes\n\n- `sgw-agent notes note add --text <text>` adds a note [notes:write]\n",
  "commands": [
    {
      "name": "note add",
      "about": "Add a note",
      "permission": "notes:write",
      "args": [
        {"name": "text", "help": "The note", "kind": "string", "required": true},
        {"name": "tag", "help": "A tag; repeat for more", "kind": "list"},
        {"name": "pin", "help": "Pin the note", "kind": "bool"}
      ]
    },
    {"name": "note list", "about": "List the notes", "permission": "notes:read"}
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Must equal the key under `relay.sidecars` |
| `version` | yes | Free text, logged |
| `protocol` | yes | The protocol version it speaks ([above](#protocol-version)). Without it: [0.3.0](#compatibility-rule) |
| `features` | no | The optional features it has: `targets` ([Targets](#targets)) |
| `resources` | yes | The resources its permissions use |
| `config_schema` | no | A plugin's: the schema of its instance's settings ([Settings schemas](#settings-schemas)) |
| `target_schema` | no | A plugin's: the schema of a target's settings |
| `about` | no | One line for the sidecar's entry in `sgw-agent --help`. Without it, the entry lists the commands |
| `guide` | yes | How to use it, for the agent ([below](#writing-the-guide)) |
| `commands` | no | The commands |
| `commands[].name` | yes | 1–3 words, space-separated: `note add` |
| `commands[].about` | yes | One line for `--help`. A group (`note` of `note add`) has no text of its own: its `--help` line lists the words under it |
| `commands[].permission` | yes | `<resource>:<action>`, the resource one of its own. With `target`: the name a target grants it by, a word (`read`) or `<resource>:<action>` |
| `commands[].target` | no | `true`: the command acts on one target ([Targets](#targets)). Read only with the feature `targets` |
| `commands[].locate` | no | `true`: before the call the gateway asks where its items are (`POST /locate`). Only with `target` |
| `commands[].file` | no | `true`: it returns a file, one item with `name`, `media_type`, `size` and `text` or `content_base64` ([Files](#files)). Only with `target` |
| `commands[].args` | no | The arguments |
| `args[].name` | yes | `--<name>` on the command line, `"<name>"` on the wire |
| `args[].help` | no | One line |
| `args[].kind` | no | `string` (default), `int`, `bool`, `list` |
| `args[].required` | no | Default `false` |
| `args[].aliases` | no | Other names the command line takes it by (`["next"]`: `--next` for `--cursor`); the wire has `name` only. An older `sgw-agent` takes `name` only |

A missing required field makes the whole describe unreadable, and the sidecar is not connected.

### Argument kinds

| `kind` | On the wire | On the command line |
|---|---|---|
| `string` | a JSON string | `--text hi` |
| `int` | a JSON integer (`3`, not `3.0`) | `--limit 3` |
| `bool` | `true` / `false` | `--pin` (a flag) |
| `list` | a JSON array of strings | `--tag a --tag b` |

### What the gateway checks

A **word** is lower-case letters, digits, `_` and `-`, starting with a letter.

| Rule | Example refused |
|---|---|
| `protocol`, when given, is one the gateway speaks | `"protocol": 2` |
| a feature is a word | `"features": ["Batch V2"]` |
| `name` equals the key under `relay.sidecars` | `"name": "memo"` under `relay.sidecars.notes` |
| every resource is listed in `relay.sidecars.<name>.resources` | `"resources": ["notes", "s3"]` |
| `guide` is not empty | `"guide": " "` |
| every `[resource:action]` in the guide uses one of its resources | `merge with [pr:merge]` |
| a command name is 1–3 words | `Note Add`, `a b c d` |
| no command name is the start of another (a group cannot be a command) | `note` and `note add` |
| a permission is `<one of its resources>:<word>` | `pr:merge`, `notes` |
| an argument name is a word, and not `help` or one of sgw-agent's global options (`repo`, `verbose`, `show-unavailable`) | `Text`, `help`, `repo` |
| no argument is declared twice | two `text` |
| an alias is a word, not `help`, `target`, `json`, `out`, `force` or one of sgw-agent's global options (`repo`, `verbose`, `show-unavailable`), and no other argument's name or alias | `"aliases": ["text"]` beside `text` |
| a `bool` argument is not `required` | `{"kind": "bool", "required": true}` |
| `about`, `commands[].about` and `args[].help` are one line of at most 120 characters, with no control character and no `[` or `]` | `"Notes\nhelp  Print this message"`, `"Notes [not available: …]"` |
| `guide` has no control character but newline and tab | an escape sequence (`\u001b[2J`) |

The configuration adds:

- its name is not an `sgw-agent` command (`setup`, `guide`, `whoami`, `github`, `pr`, `issue`,
  `ci`, `project`, `release`, `repo`, `security`, `search`, `help`);
- its resources are never the gateway's (`ci`, `issue`, `pr`, `project`, `release`, `repo`,
  `search`, `security`);
- no two sidecars claim the same resource.

A refused describe is audited as `sidecar_refused`, and every call answers 503 with the reason.

With the feature `targets` ([Targets](#targets)):

| Rule | Example refused |
|---|---|
| a command with `target` is a built-in's (0.3.x) | a sidecar of one's own that declares one |
| its permission is a word, or `<one of its resources>:<word>` | `pr:read`, `Read` |
| it has no argument `target` (the CLI's `--target`) | `{"name": "target"}` |
| no command starts with `targets` (the CLI's `sgw-agent <name> targets`) | `targets show` |
| `locate` only with `target` | |
| `file` only with `target`, and no argument `out` or `force` (the CLI's) | `{"name": "out"}` |
| every name the project's targets allow or deny is one of its commands' (a built-in) | `deny: [wirte]` |

### When it is read

- On the first call or the first `GET /relays` (agent setup), then kept.
- A failed read is not kept: the sidecar may still be starting, and the next call looks again.
- When a call names a command the kept describe does not have, it is read once more. A sidecar
  updated in place answers its new commands without restarting the gateway, but `GET /relays`
  keeps listing the describe it read. `sgw recreate` recreates the gateway and the sidecar both,
  and the agent's CLI then shows them.

## `POST /command`

The request. Everything in it has been checked.

```json
{
  "command": "note add",
  "permission": "notes:write",
  "project": "my-project",
  "args": {"text": "hi", "tag": ["a", "b"]},
  "credentials": {"api_key": "…"}
}
```

| Field | Meaning |
|---|---|
| `command` | The command's name as declared |
| `permission` | The permission the gateway checked, for your log |
| `project` | `relay.project.name` |
| `args` | Only declared names, every required one, each of its kind. An omitted or `null` argument is absent |
| `credentials` | `relay.sidecars.<name>.credentials`, values from the secret store. `{}` when none are configured |
| `target` | For a command with `target` only: `{"name": <logical name>, "settings": {…}}`, the target's keys but `allow` / `deny`, as written ([Targets](#targets)) |
| `service` | A built-in only: `{"host": …, "path": …, "deployment": …, "timezone": …, "rate": …}` from `relay.sidecars.<name>`; `path`, `timezone` and `rate` only when set |

The reply. Every field is optional; `calls` defaults to `[]`.

```json
{
  "message": "added note 1",
  "data": {"id": 1, "text": "hi"},
  "calls": [{"method": "POST", "path": "/v1/notes", "status": 201}]
}
```

```json
{
  "error": {"status": 404, "message": "no note 7"},
  "calls": [{"method": "GET", "path": "/v1/notes/7", "status": 404}]
}
```

| Field | Meaning |
|---|---|
| `message` | For the agent to read: what happened, in a sentence or a few lines |
| `data` | For the agent to parse. `sgw-agent` prints it (as JSON) when there is no `message` |
| `error.status` | The HTTP status the agent gets (an invalid one becomes 502) |
| `error.message` | What went wrong and what to do; the agent reads it |
| `unsupported` | What this sidecar does not have for the call ([Unsupported](#unsupported)). The command is refused |
| `items` | For a command with `target`: everything it returns, `[{"scope": {…}, "data": …}]` ([Targets](#targets)) |
| `calls` | Every upstream call made for this command. The gateway writes each to its audit as `api_call`. A call may carry `detail`, what the service said where the agent got a fixed text (#678): it goes to the audit only |
| `warning` | A built-in only: one line for the gateway's log (#718: its service rate limited calls repeatedly). The agent does not see it |

Report calls even when the command failed. Leaving one out hides nothing: the connection still
crossed the gateway's 443 passthrough, which logs it.

### Status codes the agent sees

| Status | When |
|---|---|
| 200 | The reply had no `error` |
| `error.status` | The reply had an `error` |
| 400 | An argument is unknown, missing or of the wrong kind (the sidecar is not called) |
| 403 | The project does not grant the command's permission, or the named target does not (the sidecar is not called); or an item the command would act on is outside its target (nothing is done) |
| 404 | No such sidecar, or no such command after re-reading the describe |
| 429 | `error.status` 429 from a built-in: rate limited (`rate limited by <service>; retry after N s`, or `too many calls to <service> at once …` when the sidecar paces), audited as `rate_limited` |
| 501 | The reply was `unsupported`: the command is not done |
| 502 | The reply is not readable JSON |
| 503 | The sidecar does not answer, answered non-2xx, did not reply in time, its describe was refused (another protocol version included), or a credential is missing or the secret store is locked |

### Limits

| What | Limit |
|---|---|
| The agent's request to the gateway | `relay.limits.api_body_max_bytes` (1 MiB by default) |
| An answer the gateway, or a GitHub forge sidecar, reads from the GitHub API | `relay.limits.upstream_body_max_bytes` (8 MiB by default; the gateway hands it to the sidecar as `upstream.response_cap`) |
| A reply the gateway reads | 32 MiB |
| One exchange, connect to last byte | 120 s |
| What the sidecar reads | Its own choice. Cap it; the template takes 8 MiB |

## Configuration

`config.yml`:

```yaml
relay:
  sidecars:
    notes:
      socket: /run/sekimore-sidecars/notes.sock   # absolute, on the shared volume
      resources: [notes]                          # what its describe may claim
      # optional: true                            # 0.3.4+: only some people use it (below)
      credentials:                                # optional; sent with each call
        api_key: "{notes/api_key}"                # a reference, never the value
  project:
    permissions: [pr:create, notes:read, notes:write]
```

- `resources` is what the operator allows. A describe that claims more is not connected.
- `credentials` values are references written `"{key}"`. Each person sets the value on the host:

  ```sh
  sgw var set notes/api_key --secret     # --secret: write-only, never shown back
  ```

  A value written in `config.yml` is refused: the file is in the worktree, readable from dev.
- 0.3.4+ (#894): `optional: true` for a sidecar only some people on the project use. For a
  credential only optional sidecars name:
  - `sgw login` asks for it after the required values; an empty answer skips it. Without a
    terminal it says so in one line and goes on.
  - `sgw check` says `not set up` and what sets it, as a warning: the sidecar is not asked, and the
    exit status is unchanged.
  - A call to the sidecar is refused before the sidecar hears of it: `the notes sidecar is not set
    up: it is optional, and {notes/api_key} is not set for this person; … sgw var set notes/api_key`.

  A credential another sidecar that is not optional also names stays required. Not on a forge
  relay (`github`).
- `upstreams` is for forge relays only.
- After adding or changing a sidecar, the operator runs `sgw recreate` on the host: the gateway
  reads `config.yml` again, the sidecar's compose service is recreated, and the agent's setup in
  dev picks up the new commands and guide. `sgw refresh` re-runs only that setup, for a sidecar
  that was still starting.
- A sidecar's permissions (`notes:read`) go in `relay.project.permissions` **only**. Repository,
  upstream and board layers refuse them: the resource is not about a repository.
- 0.3.2+: per target (a Redmine project, a Confluence space), the same key holds the sidecar's
  name, then a logical name, then the target. `allow` / `deny` are the sidecar's permission names
  (`read`, or `resource:action`); the other keys are the sidecar's own, kept as written. A key
  that is neither `github` nor a command sidecar is ignored, with a warning, as before 0.3.2:

  ```yaml
  relay:
    project:
      permissions:
        redmine:
          tracker:
            project: ops-tracker
            allow: [read, comment, status]
  ```

  A target grants the commands of a **built-in** sidecar that act on a target, and nothing else
  ([Targets](#targets)). For a sidecar of one's own the targets grant nothing, as in 0.3.1.

The compose service runs next to the gateway, on the internal network, with the socket volume.
It is named `sekimore-<name>`, `<name>` being the key under `relay.sidecars`. `sgw recreate`
recreates (`docker compose up -d --force-recreate --no-deps`), after the gateway, every sidecar
service the compose declares, running or not: such a service, one on the gateway's image with a
`restart:` policy (a one-shot job is not a sidecar), one that mounts the volume the gateway
keeps the sockets in (`/run/sekimore-sidecars`), and a plugin's (labelled
`io.sekimore.instance`, [below](#built-in-sidecars)). Never dev. `sgw restart` restarts the same
services' running containers. Each container is named; one not running a few seconds later, not
recreated, or crash-looping is named on stderr, and the exit status is 1. `--sidecars` acts on
them alone: the gateway keeps the relay settings it read, so a change to a target's `allow` /
`deny` or another relay setting needs `sgw restart` or `sgw recreate` without it. What
a sidecar keeps in memory is lost then, which is why it keeps nothing it cannot lose. (A
built-in keeps one thing between calls: its pace, below. That is not data, and a fresh start
after a recreate is right.) A
configured sidecar with no `sekimore-<name>` service is named in one line, and the recreate
goes on.
See [the template's README](../examples/sidecar-template/README.md#compose).

## Targets

The optional feature `targets` (0.3.2+, experimental). A command may act on one **target**: a
Redmine project, a Jira project, a Confluence space. In 0.3.x only a built-in sidecar's commands
may ([Built-in sidecars](#built-in-sidecars)): the gateway holds what comes back to the target
with rules the built-in's kind makes.

```yaml
relay:
  project:
    permissions:
      redmine:                       # the sidecar's key under relay.sidecars
        ops:                         # logical name: what the agent says
          project: ops               # the target's settings: the kind's own
          subprojects: true
          exclude: [ops-secret]
          allow: [read, comment]     # the names its commands are granted by
          deny: [comment]
```

A change to a target (`allow`, `deny`, its settings) or to any other relay setting is read by the gateway when it starts: run `sgw restart` (or `sgw recreate`). `sgw restart --sidecars` does not apply it.

### The decision

| | Command without `target` | Command with `target` |
|---|---|---|
| The agent sends | `{"args": …}` | `{"args": …, "target": "ops"}` (`--target ops`) |
| Decided on | the project-wide keys (`notes:read`), as before | that one target: its `allow` has the name, its `deny` does not, and the project-wide `deny` does not |
| The project-wide `allow` | grants it | is never read: a grant there reaches no target |
| A target given anyway | 400 | — |
| No target, or one the project does not have | — | 400 / 403 with the logical names that allow it |

A grant on one target never reaches another: the gateway sends the target it decided on, and
nothing else names one.

A project-wide `deny` reaches every target of the sidecar whose resource it names (#849). A
target's `resource:action` is denied by that key; a word (`read`) by `<resource>:read` for any
resource the sidecar serves: `jira:read` for a built-in Jira, `jira-legacy:read` for that plugin
instance alone. In 0.3.x a built-in or a plugin instance serves one resource, so that is the
only form a config can take; the rule for a sidecar serving several (`[ticket, wiki]`, where
`ticket:read` or `wiki:read` denies the word `read`) is for the third-party targets to come.
What it denies is gone from `whoami`, from the targets a command lists, and from the call, which
is refused (403) naming the deny.

For a sidecar with a kind (a built-in or a plugin), the gateway checks each project-wide `allow`
and `deny` key's action when it loads the configuration: it must be a name the kind's targets
may be granted, or the action of a command that needs no target. A misspelt `jira:raed` is
refused with the list of valid names, as a target's own `allow` / `deny` is, rather than
denying nothing.

### What crosses

1. `POST /command` carries `target: {"name", "settings", "grants"}`: the target's keys but
   `allow` / `deny`, as written, and (0.3.6+, #903) `grants`, the permissions the target grants
   in effect: its `allow`, less its own `deny` and the project-wide one (#849), sorted. A kind
   may narrow what a command shows by them (Redmine's `time summary` shows what an issue is only
   where `read` is granted). Every sidecar with targets gets it, a built-in, a plugin instance or
   one of one's own. `grants` is absent from an older gateway and from the `/command` that
   makes a rule or resolves a target; a sidecar takes it absent as granting nothing beyond
   the command's own permission. It never widens a call: the gateway has already decided it.
2. For a command with `locate`, the gateway first sends the same request to `POST /locate`. The
   sidecar answers where the items the command would act on are, as `items` with `scope` and no
   `data`. One outside the target, or without a `scope`, refuses the command (403, audited
   `target_refused`); nothing is sent to `/command`. A reply without `items` refuses it too (502);
   `[]` is an answer.
3. The reply carries what it returns in `items`, each with its `scope`:

   ```json
   {"items": [{"scope": {"path": ["platform", "platform-api"]}, "data": {"id": 7}}], "calls": [...]}
   ```

   | `scope` field | Meaning |
   |---|---|
   | `path` | From the top of the service down to the item's container: Redmine projects (`["platform", "platform-api"]`), a Jira project key (`["OPS"]`), a Confluence space key then the page ids above the page and the page (`["HB", "1001", "1002"]`) |
   | `labels` | Its labels, where the service has them |
   | `kind` | Its kind, where the service has one (a Jira issue type) |

   The gateway keeps an item only when its `scope` is inside the target, and leaves out one
   outside it or without a `scope` (audited `item_left_out`, with the count and the first reason).
   The agent gets `{"target": "ops", "items": [<data>…]}`, without a count of what was left out.
   A refusal at locate tells it the item is not in the target, not why. A reply with `data` is
   refused (502): it could not be held to the target.
4. #717: a target whose settings name something by other than its id (a Confluence page tree by
   title; `Builtin::resolves`) is resolved first: the gateway sends the target to `POST /resolve`,
   and the built-in answers `data: {"settings", "said", "unresolved", "names"}` — the settings
   with each name it resolved replaced by the id (a string becomes a number under the keys
   `Builtin::resolved_keys` names, nothing else changes; the gateway refuses any other answer,
   502), what each resolved to, what did not resolve and why, and each name's place and id
   (audited `target_resolved` / `target_unresolved`). The gateway makes the rule and sends
   `/locate` and `/command` from these settings. It resolves every target when it starts and
   refuses a target's calls (503) until it has; then it asks again on a call 10 minutes later (1
   minute while a name did not resolve); calls that arrive together wait for one answer. What a
   name marked `remember` resolved to is kept in the gateway's state directory
   (`resolved-names.json`); one that resolves to another id later is held to both — an exclusion
   excludes both, anything else is put back unresolved — audited `target_changed` and failing
   `sgw check` until `config.yml` changes. `sgw check` records too. A record that cannot be read
   or written closes the target (503). A rule left with a name it could not
   resolve is **closed** where the name excludes, or where a narrowing names nothing else: the
   command is refused (403, audited `target_closed`) before anything is sent, and the agent is
   told the target is closed, not which name.

### Who checks what

The kind turns a target's settings into a rule for each permission (`project: ops, subprojects:
true, exclude: [ops-secret]` → root `ops`, its subtree, minus `ops-secret`): a plugin with the
feature `rule` makes it ([below](#rules-post-rule)), otherwise the gateway's code for the kind
does. The rule admits an
item when its `path` names the root once; without the subtree, the root is the last element; no
element from the root down is excluded; and labels and kind pass the target's narrowing. **An
exclusion wins.** The gateway applies it, at locate and on every reply item.

| Checked | By |
|---|---|
| The target is the project's, and allows the permission; no deny | the gateway |
| The settings the sidecar acts on are the target's | the gateway (it sends them) |
| The rule a target's settings make | **the plugin** with the feature `rule` (`POST /rule`); the gateway checks its shape, refuses it when it is wider than the gateway's own for a kind it knows, and shows it in `sgw check`. Otherwise the gateway's code for the kind |
| An item's place against the target (root, subtree, exclusions, labels, kind) | the gateway, from `scope` |
| An item's `scope` itself: which project or page tree it is in, at the time of the call | **the built-in sidecar**, from the service (its upstream calls are audited) |
| A search or a listing asks the service within the target (no subprojects unless granted) | **the built-in sidecar**; the gateway still drops what comes back outside |
| `/locate` names every item the command will act on, and the command acts on those; an item moved between the two is checked again by the built-in where the service lets it | **the built-in sidecar** |
| The sidecar reaches only `relay.sidecars.<name>.host` | **the built-in sidecar**'s client; the 443 passthrough routes by name and cannot tell which container dialed |
| A setting that narrows a write beyond place (Redmine's `transitions`, `fields`) | **the built-in sidecar**, from the settings the gateway sends; the gateway checks their shape when `config.yml` is loaded |
| `message` | not checked: one or a few sentences the built-in writes |

A third party's sidecar is not trusted with these in 0.3.x; that is why only a built-in may
declare a target.

### Rules (`POST /rule`)

The optional feature `rule` (#743, operator decision 1 A): the plugin turns a target's settings into
the rule the gateway enforces, so a plugin can add a target setting without an update of the
gateway. A `plugin:` instance of a kind this gateway has only; the gateway decides, as before,
whether the target grants the command, and holds every item to the rule.

**No wider than the gateway's own** (operator decision, 2026-12-10). For a kind the gateway
knows (jira, confluence, redmine), the gateway also makes its own rule for the target, from the
settings it knows, and refuses a plugin's rule that would admit anything its own does not (502,
audited `rule_wider`; nothing is located or sent; `sgw check` fails on it). A plugin's rule
passes when it has the same root, read the same way (`root_first`); takes what is under the root
only where the gateway's does (`subtree`); keeps every exclusion of the gateway's (`exclude`,
`labels_exclude`, `kinds_exclude`, more may be added); and keeps each narrowing the gateway's has
(`only_under`, `labels_only`, `kinds_only`: present, and a subset). Narrower or equal passes; a
closed rule always does. A new target setting can therefore narrow a target without a gateway
update, never widen it. A kind the gateway does not have (phase 3) has no own rule, and its
plugin decides (decision 1 A).

The request is `/command`'s, for no command: `permission` (the name the target grants the command
by), `target: {name, settings}` (resolved, #717), `service`; `credentials` is `{}`. The reply:

```json
{"rule": {"root": "OPS", "subtree": false, "labels_exclude": ["secret"]}, "calls": []}
```

| `rule` field | |
|---|---|
| `root` | required, not empty: the target's own element of an item's `path` |
| `subtree` | items below the root are in |
| `exclude`, `only_under` | path elements below the root that take an item out / it has to be under |
| `labels_exclude`, `labels_only`, `kinds_exclude`, `kinds_only` | as their names say |
| `root_first` | `root` is the path's first element only (a Confluence space key) |
| `closed` | the target admits nothing, and why (a name that did not resolve): commands are refused (403, `target_closed`) |

- **Read strictly.** A field the gateway does not know refuses the rule, against the
  [compatibility rule](#compatibility-rule): an ignored narrowing would widen the target. A new
  field comes with a new feature. Every name is plain (not empty, at most 255 characters, no
  control character).
- **Fails closed.** A rule that is not readable, a reply without `rule`, an `error` or
  `unsupported` refuses the command (502, audited `rule_refused`); nothing is located or sent. The
  gateway never falls back to its own code for a plugin that lists `rule`.
- It is asked before each command on a target (the rule follows the settings as resolved then).
  What the gateway's code for the kind closes (a name that did not resolve) stays closed whatever
  the plugin's rule says, and settings that code cannot make a rule of refuse the command (502,
  `rule_refused`); a rule wider than the gateway's own refuses it (502, `rule_wider`, above). Each
  command's rule is audited (`plugin_rule`: the rule, whether it differs from the gateway's own,
  and the gateway's own when it does). A `builtin:` instance is held to the gateway's code even when its sidecar
  lists `rule`.
- `sgw check` prints each target's rule per permission it grants, marked as the plugin's
  (`rule jira ops read:  OPS only; not labels secret (the plugin's)`), and fails on one it could
  not get.
- A target setting the gateway does not know (a top-level key; a kind's nested sections are
  still the gateway's to read) is taken for a `plugin:` instance (the ones it knows are still
  checked when `config.yml` loads), held to the plugin's `target_schema`, and sent to `/rule`. A
  plugin without `rule` would have the gateway's code leave it out of the rule, and one without a
  `target_schema` could not have it checked: either refuses the instance (503).
- A plugin without the feature (one from before 0.3.2-beta.12) is held to the gateway's code for
  its kind, as before. The built-ins list `rule` and answer with their kind's rule.

### Files

A command with `file` (0.3.2+, #685) returns a file, such as an attachment of a page or an
issue: one item, held to the target where the item that owns it is.

| field | |
|---|---|
| `id`, `name`, `media_type`, `size` | as the service has them; `size` in bytes |
| `text` | the file as text: a text type, valid UTF-8 |
| `content_base64` | otherwise, its bytes |
| `drawio` | `expanded` (its compressed diagrams expanded), `plain`, or `not expanded: <why>` |

`sgw-agent` adds `--out <path>` and `--force` of its own, never sent. Files are written under
one directory only: `~/sekimore-files` (made 0700), or `SEKIMORE_FILES_DIR` set in the image;
never the workspace, never where an argument points outside it. A files directory that is a link
is refused. (The variable is read from the environment: the agent's own shell can set it too, so
it keeps files out of the workspace by default, not against an agent that means otherwise.)

- text without `--out` prints as an item's text does (control characters, bidirectional
  overrides and invisible marks left out, line breaks and tabs kept);
- anything else is written there under the attachment's name made safe (its last part; letters,
  digits, `.` `-` `_` and spaces; no leading `.` or `-`), or at `--out`, and the full path is
  printed. Its bytes never go to the terminal, `--json` or not;
- `--out` is a path inside that directory: plain names only (no `..`, `.`, or absolute path),
  subdirectories made 0700; a link on the way, or a place that resolves outside it, is refused.
  An existing file is kept without `--force` (checked before the call when `--out` names it);
  `--force` writes beside it and renames over it: a link there is replaced, not followed;
- `--json` prints one JSON document: the text in it, or where the file was written (`out`, the
  full path) and how many bytes (`written`);
- a command that returns a file waits 250 s for the gateway, which waits up to 120 s for each of
  `/locate` and `/command`; a download has until 110 s after its call started.

A built-in returns at most `relay.sidecars.<name>.attachment_max` bytes (default 20 MiB, at
most 23 MiB, so the base64 fits the 32 MiB the gateway reads from a sidecar); one larger is
refused with 413. The shared parts are in `relay/src/forge/builtin/attachment.rs`: the
permission name `attachment`, the cap, how a listing line and an item's `show` name
attachments, picking one by `--name` / `--id` among the item's own, and the item above.

## Built-in sidecars

Command sidecars in the gateway's image, written in Rust like the forge relay: Confluence
([docs/confluence.md](confluence.md), #596), Redmine ([docs/redmine.md](redmine.md), #595)
and Jira ([docs/jira.md](jira.md), #651); `echo` is the example (no network; each item is
where the agent says it is), in test builds only: a release gateway refuses `builtin: echo`.
Experimental in 0.3.x.

```yaml
relay:
  sidecars:
    redmine:
      plugin: redmine                       # the kind (builtin: redmine, its older spelling)
      # socket: /run/sekimore-plugins/redmine/plugin.sock   # the default: where sgw plugin install runs it
      # resources: [redmine]                # the default: the instance's name
      host: redmine.example.com             # an https-relay domain
      path: /redmine                        # optional: the context path on host
      deployment: cloud                     # Atlassian kinds: cloud | datacenter
      timezone: Asia/Tokyo                  # optional: the zone a date is read in (UTC)
      attachment_max: 20971520              # optional: the largest attachment returned, bytes
      rate: { per_second: 10, burst: 20 }   # optional: how fast it calls the service (#718)
      credentials:
        api_key: "{redmine/api_key}"        # exactly the kind's names
```

`config.yml` is refused when the kind is unknown, the resources are not the instance's name
(`plugin:`) or the kind's (`builtin:`), `plugin` and `builtin` are both written, the credentials
are not the kind's,
`host` is missing or not under `domain_handlers` with `handler: https-relay`, `path` is not a plain
path (it starts with `/`; no query, fragment, empty, `.` or `..` segment; a trailing `/` is
dropped) or is set with `deployment: cloud`, `deployment` is not one of the kind's, `timezone` is
not an IANA name, `UTC` or `±HH:MM` (#676), `attachment_max` is not 1 to 24117248 (#685), `rate`
is outside 0.1–1000 a second or a burst of 1–10000 (#718), or a target names a permission or a
setting the kind does not have. `host`, `path`, `deployment`, `timezone`, `attachment_max` and
`rate` are refused on a sidecar of one's own.

`path` (#666) puts every call under the context path, `/verify` included:
`https://<host><path>/rest/api/…`. The sidecar still reaches only `host`; a call that would climb
out of `path` is not sent.

It runs as its own compose service, a plugin (#743) that sgw writes into
`.devcontainer/docker-compose.plugins.yml` (sgw's file, never edited) and records in `sgw.toml`'s
`[plugins]`:

```sh
sgw plugin install redmine                 # the instance redmine; --as <name> for another name
sgw plugin list                            # each instance, its version, and its state
sgw plugin remove redmine
```

- `sgw plugin list` gives each instance's state: installed with `config.yml` not updated,
  installed and not running (`sgw recreate` starts it), running, running and not yet picked up
  by dev (`sgw refresh`), or running and listed by dev as not available
  (`sgw-agent --show-unavailable` in dev says why). When docker does not answer, it says so
  instead of whether the plugin runs.
- dev's `sgw-agent` knows the sidecars its last setup saw. `sgw recreate` runs that setup again,
  and so does `sgw restart` when it starts the gateway on a new configuration (#842); otherwise
  `sgw refresh`.
- `remove` leaves the instance's socket volume until no container mounts it: the next
  `sgw recreate` offers to delete it, or prints the `docker volume rm` that does.

- The version of a built-in is the gateway's (`redmine = "redmine@gateway"`): its image is the
  gateway's, at the project's pin, and `sgw update --apply` moves it with the gateway.
- Each instance is the service `sekimore-<name>` on the internal network, with its socket alone
  on a volume of its own (`/run/sekimore-plugins/<name>/plugin.sock`), mounted by it and the
  gateway only. `relay.sidecars.<name>.socket` names that path.
- `install` writes no `config.yml`: it prints the lines to add, and `sgw recreate` asks the
  operator to approve them (#793).
- The services sgw wrote on this host are sgw's own (#741): not asked about. A change to the
  file outside sgw, or a plugin another host installed (the file and `sgw.toml` are committed),
  is shown and asked about until `sgw plugin install` is run here. `sgw update --apply` lists the
  plugins `sgw.toml` has that this host has not installed and asks whether to install them (#908):
  yes installs them as `sgw plugin install` does, before the settings are checked, so the one
  approval it records is what `sgw restart` and `sgw verify` read. No, or no terminal, installs
  nothing, asks about their services as before, and prints the `sgw plugin install` commands.
  Yes changes the set of settings to approve (their services are no longer in it), so an
  `--approve <hash>` printed by an earlier run without them installed no longer matches.
- A built-in written by hand into `docker-compose.relay.yml` before (now sgw's, rewritten by
  `sgw update`) or moved into `compose.local.yml` by `sgw update --migrate`: `sgw plugin list`,
  `sgw recreate` and `sgw check` name the `sgw plugin install` command and the `socket:` to change.

### Several instances

A kind runs as several instances, each with a name of its own (#743): two Jira sites, `jira` and
`jira-legacy`. With `plugin:`, an instance

- serves the resource named after it: `jira-legacy`, so its project-wide permissions are
  `jira-legacy:<action>` and its targets are under `relay.project.permissions.jira-legacy`. Two
  instances never claim one resource. (`builtin:` keeps the kind's resource as before, so two
  `builtin: jira` still clash.)
- listens on `/run/sekimore-plugins/<name>/plugin.sock`. A `socket:` written for it has to be
  under `/run/sekimore-plugins/<name>/`, the volume sgw mounts for it alone; and no two sidecars
  may name one socket (another listening there would answer as it, and be sent its credentials).
- has its own host, deployment, credentials and targets. A grant on one never reaches another.

The gateway tells each sidecar its resources in the `Sekimore-Resources` header; a built-in serves
the one it is given in place of its kind's (its describe, its permissions and its guide's
`[resource:action]`). A sidecar from before this ignores the header and claims its kind's
resource: as any `plugin:` instance not named after its kind it is not connected (503,
`sidecar_refused`), with what to update. As the instance named after the kind it is unaffected.
`sgw plugin install` prints `builtin:` (socket and resources written out) for a project pinned to a
gateway from before `plugin:`, and refuses a second instance of a kind there.

**Deprecated, removed in 0.4.0** (#835; the built-ins leave the gateway's image then): `builtin:`,
and a built-in's service written by hand into `docker-compose.relay.yml` or `compose.local.yml`
(`sekimore-relay sidecar <kind>`). Both work unchanged in 0.3.x. `sgw check`, `sgw verify`,
`sgw recreate` and `sgw plugin list` warn about each: a hand-written service with the
`sgw plugin install` that replaces it, and `builtin:`, where the project's gateway reads
`plugin:`, with the lines to write in its place:

```yaml
    jira:
      plugin: jira        # in place of builtin: jira; socket and resources lines deleted
```

An instance not named after its kind is also told to rename its permissions (`redmine:read`
becomes `tracker:read`), since with `plugin:` it serves the resource named after it.

```sh
sgw plugin install jira --as jira-legacy
```

### Settings schemas

A plugin publishes the shape of its settings in its describe (#743), so it can add a setting
without an update of the gateway or of sgw, and a settings form can be drawn from it:

- `config_schema`: `relay.sidecars.<name>` without the gateway's own keys (`plugin`, `builtin`,
  `socket`, `resources`, `redact`), with `credentials` as written (references, never values);
- `target_schema`: a target's keys but `allow` / `deny`.

They are JSON Schema 2020-12, in a subset the gateway reads whole:

| Keywords | |
|---|---|
| `type`, `properties`, `required`, `additionalProperties`, `items`, `enum`, `const` | |
| `pattern`, `minLength`, `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `minItems`, `maxItems`, `uniqueItems` | `pattern` is unanchored, as JSON Schema's |
| `if` / `then` / `else`, `allOf` | credentials by deployment |
| `title`, `description`, `default`, `examples`, `$schema`, `$comment` | not checked |
| `x-sekimore-host: true` | the string is a host the plugin reaches: it has to be an `https-relay` domain. Beside `type: string`, and not inside `if` |
| `x-sekimore-secret: true` | a credential (under `/properties/credentials/`, whose value in `config.yml` is a reference to the secret store); anywhere else, and in a `target_schema`, it refuses the schema: the operator would write the secret into `config.yml`, which dev reads |
| `x-sekimore-title: {ja: …}` | for a settings form; not checked |

A schema with any other keyword, a schema whose top is not `type: object`, an object (`type:
object`, `properties` or `required`) that does not state `additionalProperties`, or
`x-sekimore-host` on anything but `type: string` refuses the plugin: a constraint the gateway
ignored, or a key it took without knowing it, would let through what the plugin meant to refuse.
`pattern` is Rust regex syntax (close to ECMA-262 for common patterns; `\d` matches any Unicode
digit); `enum` and `const` compare JSON values exactly (`1` is not `1.0`).

When a `plugin:` instance connects, the gateway holds its settings to `config_schema` and each of
its targets to `target_schema`. A failure refuses it (503, `sidecar_refused`) with where and whose
schema, and `sgw check` says it on the plugin's line:

```
sidecar jira-legacy: error — the jira-legacy sidecar is not connected: relay.sidecars.jira-legacy: /deployment: "server" is not one of "cloud", "datacenter" (the schema jira-legacy 0.3.2 publishes)
```

- What the gateway knows (`host`, `deployment`, `credentials`, …, and a built-in kind's targets)
  is still checked when `config.yml` is loaded, as for `builtin:`. A key it does not know is taken
  for a `plugin:` instance only, kept as written, held to the schema, and sent with each call in
  `service`. On `builtin:` or a sidecar of one's own it refuses the configuration, as before.
- A plugin that publishes no `config_schema` (one from before 0.3.2-beta.12) is connected as
  before, unless the instance has a key the gateway does not know: that cannot be checked, and
  refuses it.
- A new target setting needs no gateway update when the plugin makes its rules
  ([`POST /rule`](#rules-post-rule)).
- The built-ins publish both schemas.
- `config.yml` is approved on the host (#793): a plugin's own setting is a line of the diff like
  any other.

The gateway image says what it speaks in its labels, read without running it:
`io.sekimore.protocols=1`, `io.sekimore.features=targets,rule`.

**`host` is reachable from dev too.** An `https-relay` domain resolves to the gateway for every
container, and the 443 passthrough forwards dev's TLS to it as it does the sidecar's (SNI check,
upload cap, `https_passthrough` in the audit). Without the credential, which never reaches dev,
dev can do there what anyone without an account can: the login page, and whatever the instance
shows anonymously (public projects or spaces, an anonymous API). Turn anonymous access off on the
instance, or accept that. Targets and permissions hold only for what goes through the sidecar.

The framework (`relay/src/forge/builtin`) gives each kind:

- the describe, with the feature `targets` and a guide that ends by saying what the service
  returns is untrusted text;
- `/command`, `/locate`, `/resolve` (#717) and `/verify`. `/verify` is the hook for `sgw verify` / `sgw check`: a
  cheap authenticated call that shows the host and the credential work. It names no command and
  no target; it carries the project's targets of that sidecar as `targets: [{name, settings}]`
  (#675), and a kind may check what they name against the service (`Builtin::check_targets`;
  Redmine: each `project` and `exclude`; Jira: each `project` and the issue types it names;
  Confluence: each tree written by title, resolved, as `data.targets`; the gateway adds each
  `title → id` to the line, and fails it, failures first, on a title that does not resolve or
  names another page than the one it remembers). `sekimore-relay check` (so `sgw check`, and `sgw verify`'s first item) calls it for
  each built-in and prints a line per sidecar; a failure makes it exit 1. `sgw verify`'s item
  `builtin_sidecars` reads those lines and fails on one that is not `ok`;
- `Upstream::plain_http` and `Server::plain_http` (test builds only), for a kind's tests against a
  local mock of its service, through the gateway;
- the credentials of each call, dropped with it;
- #902: HTTP Basic auth for a proxy in front of the service: `credentials.basic_username` and
  `basic_password` (both or neither, on a kind that reaches a host and does not need
  `Authorization` for its own credential, `Builtin::basic_refused`) are sent by `Upstream` as
  `Authorization: Basic` on every request, to `host` only. A 401 whose `WWW-Authenticate` asks for
  Basic and is not the kind's own (`Builtin::own_unauthorized`) is answered as the proxy's, before
  the kind sees it;
- an HTTP client for `https://<host>` only, dialed at the gateway's 443 (`--via`), every call
  reported for the audit with its path (no query string). It follows no redirect, not even on the
  host: an item moved elsewhere would come back under the place asked for. A 3xx is returned;
- the pace (#718): one token bucket in the sidecar process, counting every request a command
  makes, at `rate` (default 10 a second, 20 at once). A request waits for its turn up to 2 s
  (60 s once the command has written, so it is not left half done, and never past 100 s from
  the command's start), else the command is refused with the wait. A call already waiting is
  held by a 429 another call gets. A search Jira takes as a POST is a read. The service's rate headers (Data Center:
  `X-RateLimit-Limit`, `-Remaining`, `-FillRate`, `-Interval-Seconds`) lower the rate (not
  below 0.1 a second), never raise it, and are forgotten after ten minutes without them. A 429, or a 503 with `Retry-After` (seconds or an HTTP date, held to an hour at
  most), holds every call back until then, and the agent reads `rate limited by <service>; retry
  after N s` (status 429). The gateway audits each such refusal as `rate_limited` (sidecar,
  command, wait; the 429 itself is an `api_call` with what the service's headers said). Three
  in ten minutes: one warning line in the gateway's log per ten minutes, and on the sidecar's
  `sgw check` line.
- `Upstream::get_bytes` (#685): the same client for a file: its bytes up to a cap (413 over it,
  without reading the rest), its `content-type`, and for a 3xx only the host it points at (the
  rest of a redirect can carry a token). A 3xx is not followed. Paced as a read.

A kind writes its commands, how a target's settings become a rule, and the calls.

### A long text in parts (#727)

A built-in that shows a long text a part at a time returns the whole text and says which part
was asked for, in the item's `slice`. The gateway masks the whole text ([redact.md](redact.md)),
then cuts the part, so a secret across a cut is masked in every part; with masking off it cuts
the same way. Offsets count characters of the masked text; a cut never splits a placeholder.
Read from built-ins only (they ship with the gateway); an item without `slice` is as before.

| Field | | |
|---|---|---|
| `key` | yes | The item's field with the whole text (`text`, `storage`); it becomes the part |
| `offset`, `max` | `max` yes | The part asked for. An offset past the end is refused: `--offset: 0 to <size>, the <noun>'s size in characters` |
| `label`, `noun` | yes | `page 12`, `page`: the message's words |
| `next`, `note` | | After `--offset <end>` in the message (` --storage`), and at its end |
| `outline`, `outline_next`, `headings` | | The headings only: `headings: [{offset, heading}]`, where each starts in the text sent and its words (the kind knows what a heading is); the gateway moves each offset past what masking changed before it, masks the words, and lists the first 500 as `outline`. `outline_next` follows `--offset <offset>` in its message |

The gateway fills `size`, `offset`, `complete` (the part reaches the end), `part: true` (not the whole text) and the message:
`<label> is <size> characters; this is <a> to <b>; the next part: --offset <b><next><note>`.

## What the agent sees

1. Agent setup asks the gateway's `GET /relays` (agent token). It lists each relay: connected or
   not (with the reason), its guide, and each command with whether the project may run it.
2. Setup saves the list as `relays.json` beside the env file (`SEKIMORE_RELAYS_FILE`), and appends
   each connected sidecar's guide, with the commands the project may run, to the agent's skill
   file. `sgw-agent guide` prints the same.
3. `sgw-agent` builds its commands from that file. The command line is the describe:

   ```sh
   sgw-agent notes note add --text hi --tag a --tag b --pin
   sgw-agent notes note list --limit 5
   sgw-agent notes --help
   sgw-agent redmine issue list --target ops    # a command with a target
   sgw-agent redmine targets                    # the targets, and what each allows
   ```

   Each argument is typed as declared: `int` must parse as an integer, `bool` is a flag, `list` is
   the option repeated.
4. Commands the project may not run, and sidecars that are not connected, are hidden.
   `--show-unavailable` shows them (with the reason); the gateway refuses them anyway.

Underneath, a command is `POST /x/<sidecar>/<word>/<word>` with the project token:

```json
{"args": {"text": "hi", "tag": ["a", "b"], "pin": true}}
```

The answer is `{"ok": true, "message": …, "raw": <data>}`, or `{"ok": false, "error": …}` with
the status above. `sgw-agent` prints `message`, or `data` when there is no message, or the error.
`sgw-agent whoami` lists the granted permissions on a line of their own:
`sidecar permissions (sgw-agent <sidecar> …): notes:read notes:write`. A sidecar with targets
has a line per sidecar under `sidecar targets (…)`, each target with what it allows (allow less
deny): `jira  ops: comment read; ops-read: read`.

The GitHub commands are `sgw-agent github <command>`. Their top-level form (`sgw-agent pr …`) is
deprecated: it prints a notice on stderr and is removed in 0.4.0.

## What the gateway guarantees

A sidecar may take these as given:

- A `POST /command` that arrives is allowed. The project grants its permission.
- For a command with a target: `target` is the one the project decided it on, which allows its
  permission; for one with `locate`, every item it located is inside that target.
- `args` match the declaration: no unknown name, every required one, each of its kind.
- `credentials` hold exactly what `relay.sidecars.<name>.credentials` names, from the secret store.
  No other sidecar's keys are sent.
- The audit is written by the gateway: the agent's call, and every call in `calls`. Credential
  values are never in it.

## What the gateway does not trust

- The name and resources in the describe: held to `relay.sidecars.<name>`.
- Each command's permission: it must use the sidecar's own resources.
- The guide: it may not tell the agent about permissions that are not the sidecar's.
- Its text in the agent's terminal (`about`, `commands[].about`, `args[].help`, `guide`): no
  escape sequences, and no line that could pass for the CLI's own. The CLI marks the sidecar's
  `about` as the sidecar's (`Short notes kept for this project (sidecar)`), and the brackets are
  the CLI's alone (`[not available: …]`, `[not allowed: …]`).
- The reply: its size and time are capped, and its `error.status` is checked.

Naming and granting are separate. The sidecar names what it does; only `config.yml` grants it.

## What a sidecar must not do

| Don't | Why |
|---|---|
| Store a credential (disk, memory between calls, its own config) | It arrives with every call. A copy kept is a copy to steal and to revoke separately |
| Log a credential, or put it in `message`, `data` or `error` | Logs and replies are read by people and by the agent |
| Decide permissions, or second-guess the project's grants | The gateway has decided. Two deciders disagree, and only one is audited |
| Write its own audit | The gateway's audit is the record. Report upstream calls in `calls` |
| Reach the network directly | Every exit goes through the gateway ([below](#reaching-a-service)) |
| Answer a failed command with a non-2xx status | That reads as "the sidecar is down"; use `error` |
| Keep state it cannot lose | Restarting a sidecar must be safe. Keep what matters in the service it fronts |

## Reaching a service

Run the sidecar on the internal network only. It reaches its service through the gateway's 443
passthrough, so its traffic passes the same SNI check, upload cap and audit as dev's.

1. List the service's host under `domain_handlers` with `handler: https-relay`, and under
   `allow_domains` too. A handler domain resolves to the gateway; without the allow entry the
   gateway has nowhere to send it on to.

   ```yaml
   allow_domains:
     - api.notes.example
   domain_handlers:
     api.notes.example:
       handler: https-relay
   ```

2. Dial the gateway at port 443 and keep the service's name for SNI and certificate checks. In
   Go:

   ```go
   tr := &http.Transport{
       // every connection to the gateway; the URL, the SNI and the certificate keep the service's name
       DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
           return (&net.Dialer{}).DialContext(ctx, network, "sekimore-gw:443")
       },
   }
   client := &http.Client{Transport: tr}
   resp, err := client.Get("https://api.notes.example/v1/notes")
   ```

   A name not under `domain_handlers` goes to the default upstream, not to your service.

## Forge relays: an answer on another host

Some upstream answers send the client to another host: GitHub answers a job's log
(`GET /repos/{repo}/actions/jobs/{id}/logs`) with a redirect to a storage host. A sidecar's only
way out is the passthrough for the API's own host, so it does not follow such a redirect. It
answers `/call` with `fetch` in place of `response`:

```json
{
  "fetch": {
    "url": "https://storage.example.net/logs/1?sig=…",
    "then": {"kind": "ci_log", "job_id": 1, "job_name": "", "conclusion": "", "window": 200, "before": null}
  },
  "calls": [{"method": "GET", "path": "/repos/o/r/actions/jobs/1/logs", "status": 302}]
}
```

| Field | Meaning |
|---|---|
| `fetch.url` | The upstream's `Location`, resolved against the request's URL |
| `fetch.then` | What is left of the operation once the body is in. `ci_log` is the only kind, and the gateway takes it only for `/ci/log` |

The gateway fetches `url` itself and shapes the answer from `then`. The fetch carries no
credential, goes only to `https` and to public addresses (never loopback, private, link-local
or carrier-grade NAT ranges, nor the gateway's own addresses), follows at most 3 more redirects,
each checked the same way, and reads at most 16 MiB. Each hop is audited as `redirect_fetch`
(`status: failed` with the cause when it fails in transport), a refusal as `redirect_refused`,
with the host and the path and never the query string. Errors returned to the agent name the
host and the path the same way, never the URL in full.

The built-in relay follows the same rules: its API client follows a redirect only on the API's
own origin, and hands one that leaves it to the same fetch.

## Writing the guide

The guide is how the agent learns the sidecar's commands. Write it for an AI reader.

- English, Markdown, short. Start with a `## <name>` heading.
- One line per command: the exact command line, what it does, its permission in brackets.
- Name permissions as `[resource:action]`, and only your own. Naming another (`[pr:merge]`) refuses
  the describe.
- Say what the agent cannot work out alone: limits, side effects, what a failure means and what to
  do next.

```markdown
## notes

Short notes kept by the notes sidecar for this project.

- `sgw-agent notes note add --text <text> [--tag <tag>]... [--pin]` adds a note [notes:write]
- `sgw-agent notes note list [--limit <n>]` lists the notes, newest first [notes:read]
```

Write `error.message` the same way: what went wrong and the command that fixes it.

## Checking a sidecar

```sh
curl --unix-socket /run/sekimore-sidecars/notes.sock -H 'Sekimore-Protocol: 1' http://sidecar/describe
curl --unix-socket /run/sekimore-sidecars/notes.sock http://sidecar/command \
  -H 'Content-Type: application/json' \
  -d '{"command": "note list", "permission": "notes:read", "project": "p", "args": {}, "credentials": {"api_key": "x"}}'
```

The template's tests run it this way and through the gateway:
`examples/sidecar-template/main_test.go`, `relay/tests/command_sidecar.rs`.
