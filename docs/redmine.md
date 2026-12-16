# The Redmine sidecar

[日本語](redmine.ja.md)

A [built-in command sidecar](sidecar-protocol.md#built-in-sidecars) (#595): the agent reads and
writes Redmine issues and wiki pages, and reads and logs spent time, only in the Redmine
projects `config.yml` names.
**Experimental in 0.3.x.** Off unless `relay.sidecars.<name>` has `plugin: redmine`.
`builtin: redmine`, its older spelling, and a Redmine service written by hand into
`docker-compose.relay.yml` or `compose.local.yml` still work in 0.3.x but are **deprecated and
removed in 0.4.0** (use `sgw plugin install redmine`); `sgw check` and `sgw verify` warn and print
what to write instead.

## Try it

1. `config.yml`: the sidecar, its host, and the targets.

   ```yaml
   allow_domains:
     - redmine.example.com
   domain_handlers:
     redmine.example.com:
       handler: https-relay
   relay:
     sidecars:
       redmine:
         plugin: redmine                       # socket and resources: the plugin's own (#743)
         # optional: true                     # 0.3.4+: only some people use it (docs/sidecar-protocol.md)
         host: redmine.example.com
         # path: /redmine                     # when Redmine is served under a sub-URI
         # timezone: Asia/Tokyo               # the zone dates are read in (default UTC)
         # rate: { per_second: 10, burst: 20 }  # calls to Redmine (default; 429s: docs/sidecar-protocol.md)
         credentials:
           api_key: "{redmine/api_key}"
           # basic_username: "{redmine/basic_username}"  # 0.3.6+: a site behind HTTP Basic auth (below)
           # basic_password: "{redmine/basic_password}"
     project:
       permissions:
         redmine:
           ops:                                  # what the agent calls it: --target ops
             project: ops                        # the Redmine project's identifier
             allow: [read, comment, status]
             transitions: { New: [In Progress], In Progress: [Resolved] }
           platform:
             project: platform
             subprojects: true
             exclude: [platform-secret]
             allow: [read]
   ```

2. The API key (Redmine: My account → API access key), on the host:

   ```sh
   sgw var set redmine/api_key --secret
   ```

3. The plugin: its service, in sgw's `.devcontainer/docker-compose.plugins.yml`, on the gateway's
   image and version:

   ```sh
   sgw plugin install redmine
   ```

   It prints what `config.yml` still needs (nothing once step 1 is done). Do not write the service
   into `docker-compose.relay.yml` (sgw's, rewritten by `sgw update`) or `compose.local.yml`. Set
   up by hand before `sgw plugin`: `sgw plugin list` names the command to run and the `socket:` to
   change.

4. Recreate, and check the key and the host:

   ```sh
   sgw recreate
   sgw check        # sidecar redmine: ok — redmine.example.com: the API key signs in as <login>
   ```

5. In dev:

   ```sh
   sgw-agent redmine targets
   sgw-agent redmine issue list --target ops
   sgw-agent redmine issue search --target platform --query timeout
   sgw-agent redmine issue show --target ops --id 123
   sgw-agent redmine wiki show --target ops --page Runbook
   sgw-agent redmine issue comment --target ops --id 123 --text "Looked at it"
   sgw-agent redmine issue status --target ops --id 123 --status "In Progress"
   sgw-agent redmine time list --target ops --user me --from 2026-12-01
   sgw-agent redmine time summary --target ops --by user,activity --columns week
   sgw-agent redmine time log --target ops --issue 123 --hours 1:30 --activity Development
   ```

## A site behind HTTP Basic auth

0.3.6+ (#902). Some sites put HTTP Basic auth at a reverse proxy in front of Redmine: every call
without it gets the proxy's 401. Give the instance the proxy's user name and password, as
references to the secret store like the API key, both or neither:

```yaml
relay:
  sidecars:
    redmine:
      plugin: redmine
      host: redmine.example.com
      credentials:
        api_key: "{redmine/api_key}"
        basic_username: "{redmine/basic_username}"
        basic_password: "{redmine/basic_password}"
```

```sh
sgw var set redmine/basic_username
sgw var set redmine/basic_password --secret
```

`sgw login` asks for them as for the API key (skippable on an `optional: true` sidecar).

- They travel as `Authorization: Basic …` on every call of that instance, beside
  `X-Redmine-API-Key`, to its `host` only: not to another instance or host, and not on a redirect
  (none is followed). Redmine reads the API key first, so a proxy that passes `Authorization` on
  does not change who the sidecar signs in as.
- Each instance has its own: `redmine` and `redmine-legacy` on two sites take
  `{redmine/basic_…}` and `{redmine-legacy/basic_…}`.
- A 401 whose `WWW-Authenticate` asks for Basic and is not Redmine's own (`realm="Redmine API"`) is
  the proxy's. `sgw check` and the agent say so (`… asks for HTTP Basic auth (401,
  WWW-Authenticate: Basic): a proxy in front of the service …`, or `… refused the HTTP Basic
  credentials …` when they are wrong), not that the API key was refused.
- A 401 without `WWW-Authenticate: Basic` is said as Redmine's own (the API key refused).
- A user name with `:` cannot be sent (Basic auth has no way to carry it).

## Targets

| Key | Meaning |
|---|---|
| `project` | Required. The Redmine project's **identifier** (`ops`), not its id or name |
| `subprojects` | `true`: the project and every project under it. Default: the project alone |
| `exclude` | Subprojects taken out, each with everything under it. Needs `subprojects: true`. An exclusion wins |
| `transitions` | For `status`: `{from: [to, …]}`, status names or ids (#716), `*` for any from. Without it: whatever Redmine's workflow allows |
| `fields` | For `update`: the fields it may set (below). Without it: none |
| `allow` / `deny` | `read`, `comment`, `status`, `update`, `create`, `time_read`, `time_log` (#903). None implies another |

To take a permission off every target at once, deny it project-wide as `redmine:<permission>` (`deny: [redmine:comment]` under `relay.project.permissions`). A plugin instance is named by its own name (`redmine-legacy:comment`), and the deny reaches that instance's targets alone. `whoami` leaves it out, and a call is refused (403) naming the deny (#849).

A change to a target (`allow`, `deny`, its settings) or to any other relay setting is read by the gateway when it starts: run `sgw restart` (or `sgw recreate`). `sgw restart --sidecars` does not apply it.

Where a project is (its parent chain) is read from Redmine on every call, so a project moved under
another follows its new parent.

`fields` takes `subject`, `description`, `tracker_id`, `priority_id`, `assigned_to_id`,
`category_id`, `fixed_version_id`, `start_date`, `due_date`, `done_ratio`, `estimated_hours`,
`is_private`, and `cf_<id>` for a custom field. Never the project, the status, notes or the parent.

## Commands

Each acts on one target (`--target <name>`), and is granted by the target's `allow`.

| Command | Permission |
|---|---|
| `meta [--kind tracker\|status\|priority\|version\|category\|activity] [--project <id>]` (#716) | `read` |
| `issue list [--project <id>] [--status open\|closed\|all] [--mine] [--limit n] [--offset n]` — `--next n` is the same as `--offset n` (#844), as Jira's lists continue | `read` |
| `issue search --query <text> [same options]` | `read` |
| `issue show --id <n>` (with its notes) | `read` |
| `wiki list [--project <id>]` | `read` |
| `wiki show --page <title> [--project <id>] [--version n]` | `read` |
| `issue comment --id <n> --text <text> [--private]` | `comment` |
| `issue status --id <n> --status <name>` | `status` |
| `issue update --id <n> --set <field>=<value>...` | `update` |
| `issue create --subject <text> [--description …] [--tracker <id>] [--priority <id>] [--project <id>]` | `create` |
| `time list [<time filters>] [--limit n] [--offset n]` (#903) | `time_read` |
| `time show --id <n>` | `time_read` |
| `time activities [--project <id>]`: the site's activities `--activity` takes, not a project's own (`meta --kind activity` is `read`'s) | `time_read` |
| `time summary [<time filters>] [--by <criteria>] [--columns day\|week\|month\|year] [--csv]` | `time_read` |
| `time log [--issue <n>] [--project <id>] --hours <h> [--date <d>] [--activity <name>] [--comment <text>]` | `time_log` |
| `time update --id <n> [--hours <h>] [--date <d>] [--activity <name>] [--comment <text>]` | `time_log` |

`--project` names a project inside the target; without it, the target's own.

With `--json` a reply is one JSON document; the next-page cursor and any note are in its `message` field.

### Values the filters take (`meta`)

`meta` (#716) prints one value a line: kind, id, name. Trackers are those the listed project
(`--project`, else the target's) enables (`--type` takes any of the site's); versions and
categories are the project's. Versions include those shared with it that the target lets the
agent see, marked `(shared)` without saying whose: one shared from a project the target takes,
or system-wide from outside its tree; not one owned by an excluded subproject, nor one shared
from outside the tree otherwise. `--version` takes the same versions. A closed status is marked
`(closed)`.

```
tracker 1 Bug
status 5 Closed (closed)
priority 2 Normal
version 31 2.0 (shared)
category 42 画面
```

`--json` gives `kind`, `id` (a string, as Jira's), `name`, `closed`, `shared`. A bad `--kind` is refused before Redmine
is asked. `activity` lists the time entry activities in use (#903), the site's.

### Recent change and people

`issue list` and `issue search` also take these, in any combination (#673):

| Option | Meaning | Redmine filter |
|---|---|---|
| `--since <when>` | Changed at or after it | `updated_on=>=<UTC date-time>` |
| `--sort updated` | Newest change first, then the highest id | `sort=updated_on:desc,id:desc` |
| `--assignee <who>` | Assigned to them; `none`: to no one | `assigned_to_id=me\|<id>\|!*` |
| `--author <who>` | Written by them | `author_id=me\|<id>` |
| `--updated-by <who>` | Refused: Redmine's API has no filter for it | — |

- `<when>`: a date (`2026-12-01`, its midnight in the zone in use), a date-time with its zone
  (`2026-12-01T09:00+09:00`, `…Z`), or a span back from now (`12h`, `3d`, `2w`). Anything else is
  refused.
- `<who>`: `me`, `none` (`--assignee` only), or a Redmine user id (digits), as an item's
  `assignee_id` / `author_id` shows it. Anything else (`!*`, `5|6`, `>=1`) is refused, so no
  value reads as a filter operator. `--mine` and `--assignee` together are refused.
- Without `--sort`, the newest issue first (`id:desc`), which does not move while the agent pages (#675). With `--sort updated`, a change made while paging can move an issue to another page.
- Redmine's listing does not say who made the last change.

### Ticket filters

Also on `issue list` and `issue search`, combinable with the above (#676). The spelling is Jira's
too.

| Option | Meaning | Redmine filter |
|---|---|---|
| `--status <s>` | `open` (default), `closed`, `all`, or a status by name or id | `status_id` |
| `--type <name>` | A tracker | `tracker_id` |
| `--priority <name>` | A priority | `priority_id` |
| `--version <name>` | A target version of the listed project | `fixed_version_id` |
| `--label <name>` | An issue category of the listed project | `category_id` |
| `--parent <n>` | The children of issue `n`, which must be in the target | `parent_id` |
| `--due overdue` | Due before today | `due_date=<=<yesterday>` |
| `--due before:<date>` | Due before that day | `due_date=<=<the day before>` |
| `--created-since <when>` | Created at or after it (`--since`'s forms) | `created_on=>=` |
| `--tz <zone>` | The zone dates are read in | — |

- A name is looked up in Redmine's list (`/issue_statuses.json`, `/trackers.json`,
  `/enumerations/issue_priorities.json`, the project's `versions.json` and
  `issue_categories.json`) and sent as its id: as Redmine writes it, or in another case when that
  names only one, or the id `meta` prints (#716). A name or id it does not have is refused with
  the names it has: another project's version or category is not taken. Trackers are the site's
  (`meta` lists those the project enables). A keyword (`open`,
  `closed`, `all`) wins over a status of that name.
- A version or category is the listed project's own: on a target with `subprojects`, give
  `--project` for a subproject's. Not confirmed on a real instance.
- `--parent` reads the parent first and refuses one outside the target, as it would refuse to
  show it.
- Dates (`--since` and `--created-since` with a bare date, `--due`) are read in `--tz`, else
  `relay.sidecars.<name>.timezone`, else UTC. A zone is an IANA name (`Asia/Tokyo`, from the tz
  database built in), `UTC`, or a fixed offset (`+09:00`); anything else is refused, at load for
  `timezone`. `overdue` is before today in that zone. A reply whose dates were read in another
  zone than UTC says `dates read in <zone>`, before `more: --offset <n>`.

### Each item of a listing

Short (#676): `id`, `subject`, `type`, `status`, `priority`, `assignee` and `assignee_id`,
`author` and `author_id`, `due`, `updated`, and `line`, the same on one line:

```text
#200 In Progress | High | Ann (7) | due 2026-12-01 | updated 2026-12-01T00:00:00Z | [Feature] Fix the login
```

`issue show` has the whole issue, its description and notes.

### Spent time (#903)

Its own permissions: `time_read` (`time list`, `time show`, `time summary`) and `time_log`
(`time log`, `time update`). Neither is implied by `read` or `update`, nor implies them; a
project-wide `deny: [redmine:time_log]` takes logging off every target.

`<time filters>`, on `time list` and `time summary`:

| Option | Meaning | Redmine filter |
|---|---|---|
| `--project <id>` | A project inside the target (default: the target's) | `project_id`, `subproject_id=!*\|*` |
| `--issue <n>` | The entries on that issue, which must be in the target | `issue_id` |
| `--user me\|<id>` | The entries of that user | `user_id` |
| `--from <d>`, `--to <d>` | Spent on or after, on or before | `from`, `to` |
| `--activity <name or id>` | An activity (`meta --kind activity`) | `activity_id` |
| `--tz <zone>` | The zone `today` and `yesterday` are read in | — |

- A date `<d>` is `2026-12-01`, `today` or `yesterday`. `today` is in `--tz`, else
  `relay.sidecars.<name>.timezone`, else UTC; `time log` without `--date` logs today in it. A
  date of Redmine's (`spent_on`) is a day, never moved between zones.
- Hours are `1.5` or `1:30`, more than 0 and under 1000. A comment is at most 1024 characters.
- What Redmine answers is held to the filters again, so a Redmine that ignores one does not
  widen the listing.

`time list` reads one page, its entries' issues and the projects they are placed by, within the
same budget per call as the summary (100 requests or 20 s); past it the call fails (502) and
says so. It prints one entry a line, newest day first, then the page's total:

```text
104 2026-12-02 1.00h | Bot (1) | Development | #14
101 2026-12-01 2.00h | Bot (1) | Design | no issue | plan
total 3.00 h in 2 entries on this page
more: --offset 2
```

`--json` gives `id`, `date`, `hours`, `user`, `user_id`, `activity`, `activity_id`, `issue`,
`project`, `comment`, `line`. `time show` has the entry as Redmine answers it.

`time summary` is Redmine's spent-time report (Spent time → Report):

- `--by` takes one or more of `user`, `activity`, `issue`, `version`, `tracker`, `category`,
  `status`, `project`, outermost first (`--by user,activity`), as the report's "Add" criteria.
  `version`, `tracker`, `category` and `status` are the issue's (its target version and current
  status); an entry without an issue is `[none]`, listed last. Rows are sorted by name.
- `issue`, `version`, `tracker`, `category` and `status` show what an issue is, which is
  `read`'s: they are taken only on a target that grants `read` in effect (its `allow`, not its
  `deny`, and not `deny: [redmine:read]` project-wide), and refused (403) elsewhere, before
  Redmine is asked. `user`, `activity` and `project` need `time_read` alone. The gateway says
  what the target grants with each call (`grants`, [sidecar protocol](sidecar-protocol.md#what-crosses));
  a call without it (an older gateway) is taken as without `read`. A plugin instance gets it
  too: it is the gateway's to send, whatever runs the sidecar.
- A project's own activity counts in the row of the site's it stands in for, as in the report:
  by its `parent_id` where Redmine's project listing gives one, else by the site activity of the
  same name (when exactly one has it).
- `--columns day|week|month|year` (default `month`, as the report's): a column for every period
  from `--from` (else the first entry) to `--to` (else the last), the empty ones too, headed as
  the report heads them (`2026-12-01`, `2026-49` the ISO week, `2026-1` the month, `2026`). Past
  100 columns, as the report stops, the call is refused: narrow the dates or take wider columns.
- A `Total time` column and a `Total time` row. Hours have two decimals.
- A text table, then a line with the count of entries and their hours; `--csv` (the header and
  the rows, nothing after them; with no entries, the header alone, never `(no results)`); or
`--json` (an item a row: `kind` `header`, `row` or `total`;
  a row's `level`, `criteria` with the values of the rows above it too, `hours` by column,
  `total`). With `--json`, `--csv` changes only each item's `line`.

```text
User        Activity     2026-11  2026-12  Total time
Ann                                  3.50        3.50
            Design                   3.00        3.00
            Development              0.50        0.50
Bot                         1.50     3.00        4.50
            Design                   2.00        2.00
            Development     1.50     1.00        2.50
Total time                  1.50     6.50        8.00
5 entries, 8.00 h, every page read
```

The report has no JSON API (only its HTML page and `report.csv`), so the summary is built from
`/time_entries.json`, read to its end: every page, and the issues of the entries on it, at most
100 requests and 20 s per call, every request of the call counted (the project, the account,
the activities, the issues, the pages). Past that it fails, saying so, with no partial table:
narrow it with the filters. A Redmine that answers without `total_count` fails it too (502): its
last page cannot be told from a short one. When the entries change while they are read
(Redmine's count and what was read differ, or an entry comes on two pages), it fails (409): run
it again. The pages are asked in one order, `sort=spent_on:desc,id:desc`; a Redmine that
refuses it (4xx or 5xx) is asked once more with `sort=spent_on:desc`, for that page and the ones
after it, and the audit says so.

`time log` logs time on `--issue`, else on the project (`--project`, else the target's), as the
Redmine account the API key signs in as, and no other: no `user_id` is ever sent, and `--user`
takes only `me` (or that account's own id). `time update` changes only that account's entries:
another user's is refused (403) before anything is written, whatever Redmine would allow. It
changes hours, date, activity and comment; not the issue, the project or the user. What was set
is read back, and what Redmine did not take is said. An entry that names another user, project
or issue once written is said (409, "tell a human") and audited.

## What holds it to the target

- Every command first locates what it acts on (the project, or the issue's project); the gateway
  refuses one outside the target before anything is done.
- A listing asks Redmine with `subproject_id=!*` unless the target has `subprojects: true`; the
  gateway still drops each issue outside the target. No total is passed on: a page with more behind it says `more: --offset <n>`, judged from what Redmine answered before anything was dropped, so a page can be empty and still have more. `--query` may not hold `|` (Redmine splits a value there).
- Each issue a listing gets is held to the filters it sent (#905): `--status` (a status's id; `open` and
  `closed` only where the issue's status says `is_closed`), `--type`, `--priority`, `--version`,
  `--label`, `--parent`, `--assignee` and `--author` (not `me`: Redmine's `me` takes the account's
  groups too), `--due` (the day after is taken too: Redmine reads `<=` in the account's zone),
  `--since` and `--created-since`. One issue that does not match means this
  Redmine ignores that filter (an older one ignores `parent_id`): the listing is refused, naming the
  option, rather than answered unfiltered, with what to use instead (`--status all`; for the
  dates, `--sort updated`). `--query` cannot be checked. A time is read in RFC 3339 or an older
  Redmine's `2026/12/01 10:00:00 +0900`; any other form is refused.
- An older Redmine refuses `updated_on` / `created_on` as a date-time (422, naming the field; a
  422 that names no date is passed on as Redmine said it). The listing then asks
  again by the day (the UTC day of 12 hours before the time, which starts no later in any zone),
  leaves out the issues before the time, and says so in a line before `more:`, with how many of this
  page's issues in the target it left out. An issue from before any zone's reading of that day means
  Redmine ignored the date: the listing is refused. Paging still follows what Redmine answered. A Redmine that
  refuses the date as well is refused with its words and `--sort updated` as what to use instead.
  Each page asks the date-time first again, so such a listing costs one refused request a page.
- A write reads the issue again and holds it to the target itself just before it writes.
- A time entry is placed by its own project and, on an issue, by the issue's project too. One
  outside the target is left out of a listing and of every total (the summary's included),
  refused by id, and not written. `time update` reads the entry again just before it writes.
- `time summary --by issue|version|tracker|category|status` shows what an issue is: only on a
  target that grants `read` in effect, as the gateway says with the call.
- `transitions` and `fields` are checked by the sidecar (the gateway sends the target's settings).
- A status or field Redmine silently drops is read back and said, not reported as done. An update
  Redmine took none of is an error. The read-back compares in Redmine's forms (`1:30` and `1.5`
  hours, `1` and `true`, a list field's `a,b` as a set; a list field is sent as a list).
- A write Redmine took whose read-back fails is said as done, so it is not repeated.
- A status change checks, in the issue's journal, that the status it was checked from is the one
  it changed from; a change by someone else in between is an error (409).
- `tracker_id` is refused on a target with `transitions` (nothing is written): a new tracker can bring a status the
  transitions do not allow. To change it, change the tracker in Redmine, or configure a target
  without `transitions` for it.
- An issue is shown without `parent` and without journal entries of a move between projects, a
  parent or a relation: they name issues and projects that may be outside the target.
- A redirect (a renamed wiki page) is said as moved, not followed.
- `sgw check` looks up each target's `project` and each `exclude`, and fails on one the key cannot
  see or one not under the target's project: a misspelt `exclude` would exclude nothing. It also
  fails on a status in `transitions`, by name or id, that Redmine does not have (#716).
- The API key is sent as `X-Redmine-API-Key`, only to `host`. It is not logged; the audit has
  each call's method, path (no query) and status.
- What the agent reads from Redmine is untrusted text; its guide says so.
- `host` is reachable from dev without the key ([Built-in sidecars](sidecar-protocol.md#built-in-sidecars)):
  turn anonymous access off on the instance.

## Redmine API it relies on

Written for Redmine 5.x and later; the versions are not confirmed. To be confirmed on a real
instance. A Redmine without `any_searchable` ignores it, and `issue search` then answers the plain
listing (still within the target). No redirect is followed: a 3xx is an error.

With `path` set (`path: /redmine`), every call below goes under it
(`https://<host>/redmine/issues.json`), `sgw check` included. The sidecar still reaches `host` only.

| Call | For |
|---|---|
| `GET /users/current.json` | `sgw check` (401 without a valid key) |
| `GET /projects/<id or identifier>.json` → `project.id`, `identifier`, `parent.id` | where a project is |
| `GET /issues.json?project_id=&subproject_id=!*\|*&status_id=&assigned_to_id=&author_id=&updated_on=>=&tracker_id=&priority_id=&fixed_version_id=&category_id=&parent_id=&due_date=<=&created_on=>=&sort=&limit=&offset=` | `issue list` |
| `GET /issue_statuses.json`, `/trackers.json`, `/projects/<id>.json?include=trackers` → `project.trackers` (`meta`), `/enumerations/issue_priorities.json`, `/projects/<id>/versions.json` (with shared versions, each with its `project`), `/projects/<id>/issue_categories.json` | a filter's name to its id; `meta` |
| the same with `any_searchable=~<text>` | `issue search` |
| `GET /issues/<id>.json?include=journals` → `issue.project.id` | `issue show`, locate |
| `GET /issues/<id>.json?include=allowed_statuses`, else `GET /issue_statuses.json` | `issue status` |
| `PUT /issues/<id>.json` `{"issue": {"notes", "private_notes"}}` | `issue comment` |
| `PUT /issues/<id>.json` `{"issue": {"status_id"}}`, read back | `issue status` |
| `PUT /issues/<id>.json` `{"issue": {<fields>, "custom_fields": [{"id", "value"}]}}`, read back | `issue update` |
| `POST /issues.json` `{"issue": {"project_id", "subject", "description", "tracker_id", "priority_id"}}` | `issue create` |
| `GET /projects/<id>/wiki/index.json`, `GET /projects/<id>/wiki/<title>[/<version>].json` | `wiki list`, `wiki show` |
| `GET /time_entries.json?project_id=&subproject_id=!*\|*&user_id=&activity_id=&issue_id=&from=&to=&sort=spent_on:desc,id:desc&limit=&offset=` → `time_entries`, `total_count` | `time list`, `time summary` (#903) |
| `GET /projects/<id>.json?include=time_entry_activities` → `project.time_entry_activities[].parent_id` | `time summary --by activity`: a project's activity with the site's it stands in for |
| `GET /issues.json?issue_id=<id>,<id>…&status_id=*&limit=100`, else `GET /issues/<id>.json` one by one | the entries' issues: where they are, and the summary's criteria |
| `GET /time_entries/<id>.json` → `time_entry` | `time show`, `time update`, locate |
| `GET /enumerations/time_entry_activities.json` → `time_entry_activities` | `--activity`, `meta --kind activity`, `time activities` |
| `GET /users/current.json` → `user.id` | `time log`, `time update`, `--user me` |
| `POST /time_entries.json` `{"time_entry": {"issue_id" or "project_id", "spent_on", "hours", "activity_id", "comments"}}` | `time log` |
| `PUT /time_entries/<id>.json` `{"time_entry": {"hours", "spent_on", "activity_id", "comments"}}`, read back | `time update` |

The time entry calls follow Redmine's REST API documentation as remembered, not yet confirmed on
a real instance: the filters of `/time_entries.json` (`subproject_id`, `activity_id`,
`issue_id`) and `sort=spent_on:desc,id:desc`, `issue_id` with several ids on `/issues.json`,
a project's activities with their `parent_id`, and the report's period headings.
Redmine's `report.csv` (`/projects/<id>/time_entries/report.csv`) is not used.
