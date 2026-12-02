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
  not mount (`sekimore-sidecars:/run/sekimore-sidecars` in the template's compose file).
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
   | `Sekimore-Features` | The optional features the gateway offers, comma-separated. Empty in protocol 1 |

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
| `features` | no | The optional features it has. None are defined in protocol 1 |
| `resources` | yes | The resources its permissions use |
| `about` | no | One line for the sidecar's entry in `sgw-agent --help`. Without it, the entry lists the commands |
| `guide` | yes | How to use it, for the agent ([below](#writing-the-guide)) |
| `commands` | no | The commands |
| `commands[].name` | yes | 1–3 words, space-separated: `note add` |
| `commands[].about` | yes | One line for `--help`. A group (`note` of `note add`) has no text of its own: its `--help` line lists the words under it |
| `commands[].permission` | yes | `<resource>:<action>`, the resource one of its own |
| `commands[].args` | no | The arguments |
| `args[].name` | yes | `--<name>` on the command line, `"<name>"` on the wire |
| `args[].help` | no | One line |
| `args[].kind` | no | `string` (default), `int`, `bool`, `list` |
| `args[].required` | no | Default `false` |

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
| an argument name is a word, and not `help` | `Text`, `help` |
| no argument is declared twice | two `text` |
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
| `calls` | Every upstream call made for this command. The gateway writes each to its audit as `api_call` |

Report calls even when the command failed. Leaving one out hides nothing: the connection still
crossed the gateway's 443 passthrough, which logs it.

### Status codes the agent sees

| Status | When |
|---|---|
| 200 | The reply had no `error` |
| `error.status` | The reply had an `error` |
| 400 | An argument is unknown, missing or of the wrong kind (the sidecar is not called) |
| 403 | The project does not grant the command's permission (the sidecar is not called) |
| 404 | No such sidecar, or no such command after re-reading the describe |
| 501 | The reply was `unsupported`: the command is not done |
| 502 | The reply is not readable JSON |
| 503 | The sidecar does not answer, answered non-2xx, did not reply in time, its describe was refused (another protocol version included), or a credential is missing or the secret store is locked |

### Limits

| What | Limit |
|---|---|
| The agent's request to the gateway | `relay.limits.api_body_max_bytes` (1 MiB by default) |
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

  **Not enforced yet.** A command does not say which target it is about, so these grant nothing;
  `sekimore-relay config` lists them as such. The hook-up point is `Project::target_allows`, once
  the protocol carries the target and a sidecar declares its permission names.

The compose service runs next to the gateway, on the internal network, with the socket volume.
It is named `sekimore-<name>`, `<name>` being the key under `relay.sidecars`. `sgw recreate`
recreates (`docker compose up -d --force-recreate --no-deps`) every such service the compose
declares, running or not, and no other: not dev, and not a service outside the convention. What
a sidecar keeps in memory is lost then, which is why it keeps nothing it cannot lose. A
configured sidecar with no `sekimore-<name>` service is named in one line, and the recreate
goes on.
See [the template's README](../examples/sidecar-template/README.md#compose).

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
`sidecar permissions (sgw-agent <sidecar> …): notes:read notes:write`.

The GitHub commands keep their short form (`sgw-agent pr …`); `sgw-agent github <command>` is the
long form.

## What the gateway guarantees

A sidecar may take these as given:

- A `POST /command` that arrives is allowed. The project grants its permission.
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
