# The Jira sidecar

A built-in command sidecar (#651): the agent reads and writes Jira issues in the Jira projects
`config.yml` names, through the gateway. Jira Cloud and Jira Data Center. **Experimental in 0.3.x.**
Off unless `relay.sidecars.<name>` has `builtin: jira`.

The protocol and what the gateway checks: [sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars).

## Try it

1. `config/config.yml`:

   ```yaml
   allow_domains:
     - example.atlassian.net
   domain_handlers:
     example.atlassian.net:
       handler: https-relay
   relay:
     sidecars:
       jira:
         builtin: jira
         socket: /run/sekimore-sidecars/jira.sock
         resources: [jira]
         host: example.atlassian.net
         deployment: cloud                    # or datacenter
         # path: /jira                        # Data Center under a context path
         credentials:                         # cloud
           email: "{jira/email}"
           api_token: "{jira/api_token}"
         # credentials:                       # datacenter: a personal access token
         #   token: "{jira/token}"
     project:
       permissions:
         jira:
           ops:                               # the name the agent uses
             project: OPS                     # the Jira project key
             read_exclude_labels: [secret]
             transitions: [Start Progress, Done]
             fields: [summary, labels, priority]
             create_types: [Task, Bug]
             allow: [read, comment, transition, update, create]
   ```

2. The credential, on the host:

   ```sh
   sgw var set jira/email --secret
   sgw var set jira/api_token --secret    # datacenter: sgw var set jira/token --secret
   ```

3. `.devcontainer/docker-compose.relay.yml`, under `services:` beside `sekimore-github` (same
   image tag as the gateway):

   ```yaml
     sekimore-jira:
       image: ghcr.io/amakata/sekimore-gw:<the gateway's version>
       entrypoint: [sekimore-relay, sidecar, jira, --name=jira,
                    --socket=/run/sekimore-sidecars/jira.sock, --via=sekimore-gw]
       depends_on: [sekimore-gw]
       networks: { internal-net: {} }
       volumes: [sekimore-sidecars:/run/sekimore-sidecars]
       cap_drop: [ALL]
       security_opt: ["no-new-privileges:true"]
       read_only: true
       restart: unless-stopped
   ```

4. Recreate and check:

   ```sh
   sgw recreate
   sgw check        # sidecar jira:  ok — example.atlassian.net (cloud): signed in as …
   ```

5. In dev:

   ```sh
   sgw-agent jira targets
   sgw-agent jira issue list --target ops
   sgw-agent jira issue search --target ops --jql 'status = "In Progress" ORDER BY created DESC'
   sgw-agent jira issue show --target ops --key OPS-12
   sgw-agent jira issue comment --target ops --key OPS-12 --body 'Looked into it.'
   sgw-agent jira issue transition --target ops --key OPS-12 --to Done
   sgw-agent jira issue update --target ops --key OPS-12 --set summary='New title'
   sgw-agent jira issue create --target ops --type Task --summary 'Follow up'
   ```

## Permissions

Each is granted per target, on its own; none implies another.

| Name | Commands |
|---|---|
| `read` | `issue show`, `issue list`, `issue search` |
| `comment` | `issue comment` |
| `transition` | `issue transitions`, `issue transition` |
| `update` | `issue update` |
| `create` | `issue create` |

## Recent change and people

`issue list` and `issue search` take these, in any combination (#673):

| Option | Meaning | JQL added |
|---|---|---|
| `--since <when>` | Changed at or after it, to the minute | `updated >= "-<minutes>m"` |
| `--sort updated` | Newest change first, then by key | `ORDER BY updated DESC, key DESC` |
| `--assignee <who>` | Assigned to them; `none`: to no one | `assignee = …` / `assignee is EMPTY` |
| `--author <who>` | Reported by them | `reporter = …` |
| `--updated-by <who>` | Has a change by them, within `--since` when given | `issue in updatedBy(…[, "-<minutes>m"])` |

- `<when>`: a date (`2026-12-01`, midnight UTC), a date-time with its zone
  (`2026-12-01T09:00+09:00`, `…Z`), or a span back from now (`12h`, `3d`, `2w`). Anything else is
  refused. It is sent as minutes back from now, so the account's time zone plays no part.
- `<who>`: `me`, `none` (`--assignee` only), or the `assignee_id` / `reporter_id` an item shows
  (Cloud: `accountId`; Data Center: the user name). Sent as a quoted JQL string; `me` is
  `currentUser()`, and for `--updated-by` the sidecar's account from `/myself`.
- `--updated-by` is Jira's `updatedBy()`: any change by them, not only the last one. A Jira
  without it refuses the query with its own message.
- `--sort updated` with an `ORDER BY` in `--jql` is refused. Without `--sort`, the order is as
  before: the agent's `ORDER BY`, else `updated DESC`.
- Each item has `updated`, `assignee`, `assignee_id`, `reporter`, `reporter_id`. Jira's search does
  not say who made the last change.
- With `--next`, give the same options again. A change made while paging can move an issue
  between pages.

## Target settings

| Key | Meaning | Absent |
|---|---|---|
| `project` | The Jira project key | required |
| `read_types`, `read_labels` | Read only issues of these types / with one of these labels | any |
| `read_exclude_types`, `read_exclude_labels` | Never read these | none |
| `write_types`, `write_labels`, `write_exclude_types`, `write_exclude_labels` | The same, for comment, transition, update and create | any / none |
| `transitions` | The transitions allowed, by name | any the workflow offers |
| `fields` | The fields `update` may change (`summary`, `description`, `labels`, `priority`, `assignee`, `customfield_…`) | `update` refused |
| `create_types` | The issue types `create` may make | `create` refused |

An exclusion wins over an allow. An update may not remove an excluded label, nor make an issue the
target does not let the agent read readable. `project`, `status` and `issuetype` are never updatable.
Type and label names are compared without case, so a name in another case than Jira's still narrows and excludes.

## How it is held to the target

- Search: the agent's JQL is sent as `project = "OPS" AND <read narrowing> AND (<the agent's
  condition>) ORDER BY <its order>`. A query with unbalanced parentheses or an unclosed string is
  refused. Every issue that comes back is checked again by the gateway.
- An issue is checked where it is at the time of the call: an issue moved to another project
  follows its new project. Before a write, the gateway asks the sidecar where the issue is
  (`/locate`) and refuses one outside the target; the sidecar reads it once more and writes by its
  id.
- What Jira returns is untrusted text; the agent's guide says so.
- The credential is in the secret store, sent with each call, and never reaches dev. The sidecar
  reaches only `host`, through the gateway's 443 passthrough. `host` is reachable from dev too,
  without the credential ([sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars)).

## The Jira API it uses

With `path` set (Data Center only; `path: /jira`), every call below goes under it
(`https://<host>/jira/rest/api/2/…`), `sgw check` included. The sidecar still reaches `host` only.

| | Cloud | Data Center |
|---|---|---|
| Sign-in check; `--updated-by me` | `GET /rest/api/3/myself` (`accountId`) | `GET /rest/api/2/myself` (`name`) |
| Show | `GET /rest/api/3/issue/{key}?fields=…` | `GET /rest/api/2/issue/{key}?fields=…` |
| Comments | `GET /rest/api/3/issue/{id}/comment?startAt&maxResults` | the same on `/2` |
| Search, list | `POST /rest/api/3/search/jql` (`jql`, `maxResults`, `fields`, `nextPageToken`) | `POST /rest/api/2/search` (`jql`, `startAt`, `maxResults`, `fields`) |
| Comment | `POST /rest/api/3/issue/{id}/comment` (body in ADF) | `POST /rest/api/2/issue/{id}/comment` (text) |
| Transitions | `GET`, `POST /rest/api/3/issue/{id}/transitions` | the same on `/2` |
| Update | `PUT /rest/api/3/issue/{id}` (`fields`) | the same on `/2` |
| Create | `POST /rest/api/3/issue` (`fields.project.key`, `issuetype.name`, …) | the same on `/2` |
| Auth | `Basic base64(email:api_token)` | `Bearer <personal access token>` |
