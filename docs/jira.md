# The Jira sidecar

A built-in command sidecar (#651): the agent reads and writes Jira issues in the Jira projects
`config.yml` names, through the gateway. Jira Cloud and Jira Data Center. **Experimental in 0.3.x.**
Off unless `relay.sidecars.<name>` has `plugin: jira`. `builtin: jira`, its older spelling, still
works in 0.3.x but is **deprecated and removed in 0.4.0**; so is a Jira service written by hand
into `docker-compose.relay.yml` or `compose.local.yml` (use `sgw plugin install jira`). `sgw check`
and `sgw verify` warn about both and print what to write instead.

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
         plugin: jira                       # socket and resources: the plugin's own (#743)
         # optional: true                     # 0.3.4+: only some people use it (docs/sidecar-protocol.md)
         host: example.atlassian.net
         deployment: cloud                    # or datacenter
         # path: /jira                        # Data Center under a context path
         # rate: { per_second: 10, burst: 20 }  # calls to Jira (default; 429s: docs/sidecar-protocol.md)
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

3. The plugin: its service, in sgw's `.devcontainer/docker-compose.plugins.yml`, on the gateway's
   image and version:

   ```sh
   sgw plugin install jira
   ```

   It says what it installed, that it is not running yet, and the steps left (no `config.yml`
   lines once step 1 is done), ending with `sgw plugin list`, which says whether it runs and
   whether dev has picked it up. Do not write the service into `docker-compose.relay.yml` (sgw's,
   rewritten by `sgw update`) or `compose.local.yml`. Set up by hand before `sgw plugin`:
   `sgw plugin list` names the command to run and the `socket:` to change.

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

### Two Jira sites

Each Jira site is an instance of the plugin with a name of its own (#743): its own host,
deployment, credentials, targets and permissions. The agent names the instance
(`sgw-agent jira-legacy issue list --target old-ops`); a grant on one never reaches the other.

```sh
sgw plugin install jira --as jira-legacy
```

```yaml
relay:
  sidecars:
    jira-legacy:
      plugin: jira
      host: jira-old.example.com
      deployment: datacenter
      credentials: { token: "{jira-legacy/token}" }
  project:
    permissions:
      jira-legacy:
        old-ops: { project: OPS, allow: [read] }
```

List its host under `domain_handlers` (`handler: https-relay`) and `allow_domains`, as for the
first. With `plugin:`, an instance serves the resource named after it (`jira-legacy`), so two
instances never clash.

## Permissions

Each is granted per target, on its own; none implies another.

| Name | Commands |
|---|---|
| `read` | `meta`, `issue show`, `issue list`, `issue search`, `issue attachments` |
| `comment` | `issue comment` |
| `transition` | `issue transitions`, `issue transition` |
| `update` | `issue update` |
| `create` | `issue create` |
| `attachment` | `attachment get` (#685) |

To take a permission off every target at once, deny it project-wide as `jira:<permission>` (`deny: [jira:comment]` under `relay.project.permissions`). A plugin instance is named by its own name (`jira-legacy:comment`), and the deny reaches that instance's targets alone. `whoami` leaves it out, and a call is refused (403) naming the deny (#849).

A change to a target (`allow`, `deny`, its settings) or to any other relay setting is read by the gateway when it starts: run `sgw restart` (or `sgw recreate`). `sgw restart --sidecars` does not apply it.

## Values the filters take (`meta`)

`sgw-agent jira meta --target <t> [--kind type|status|priority|version|component]` (#716, `read`)
prints one value a line: kind, id, the name as Jira shows it in the account's language, and the
untranslated name in brackets where Jira gives one that differs.

```
type 10001 タスク (Task)
status 3 進行中 (In Progress)
priority 2 高
version 20002 2.0
component 30001 API
```

- Only what the target reads: not an issue type its reading narrowing leaves out, nor a status
  only such a type has. Priorities are the site's; versions and components the project's.
- Every name filter takes the id it prints (`--type 10001`), and a target's settings may name
  types by id and transitions by the id of the status they lead to, so a localized instance
  needs no localized names.
- `--json` adds `kind`, `id` (a string, as Redmine's), `name`, `untranslated`. A bad `--kind` is refused before Jira is
  asked.

## Showing an issue (`issue show`)

`issue show --format markdown|text|raw` (#714; Markdown by default):

- `markdown`: a head of fields (`- status: …`), then `## Description`, `## Sub-tasks`, `## Links`,
  `## Attachments` and `## Comments` (`### author — time` each). Cloud's ADF and Data Center's
  wiki markup are converted: headings, lists, task lists, emphasis, links, code with its
  language, panels and quotes, tables (merged cells noted), images as
  `![name](attachment: name)` (a Cloud image without a name as `![image](attachment)`). A body's
  headings start at `####`; a body line that reads as `#` to `###` (a space or a tab after it),
  as a fence, or as a `---` / `===` line under text is escaped or set apart, so a body cannot
  forge a section. Link targets and image names are percent-encoded or stripped of what would
  end them. HTML entities in Data Center's wiki markup (`&lt;`, `&amp;`, `&#39;`, `&#x3C;`) are
  decoded, outside code, before it is converted (#745); Cloud's ADF text is plain text, an
  entity in it printed as typed. Then a `<` that could open a tag or an autolink is
  printed as `&lt;` (`a <- b` stays as written) and an `&` that would read as an entity as `\&`,
  and bidirectional, zero-width and line-separator
  characters are dropped. A table shows at most 64 columns, and a body at most 200,000
  characters as Markdown, each cut said (`--format raw` has it whole). Issue keys, URLs and
  mentions written in a body are shown as written: they are the issue's own text.
- `text`: plain text, as before, with the fields below.
- `raw`: the bodies as Jira stores them: Data Center's wiki markup, Cloud's ADF as JSON.
- Every format shows Jira's standard fields: resolution and its date, components, fix and
  affects versions, due date, parent, sub-tasks, links (the link type in its direction, then the
  other issue). A parent, sub-task or linked issue
  is looked up under the target's condition (one search, `id in (…)`) and held to its rule:
  one in the target is shown with its key, status and summary; any other only counted
  (`2 links to issues outside the target`). If Jira refuses the lookup, all are counted.
- `--json` has them as fields: `resolution`, `resolved`, `components`, `fix_versions`,
  `affects_versions`, `due`, `parent`, `subtasks`, `links`, `outside_target` (counts),
  `attachments`, and `format`.
- Attachments (#685), as Confluence's `page show` lists them: `Attachments: <count>`, then the
  first 20 a line each (`name | media type | size`, `| referenced` where the description shows
  it as an image), then `<n> more: issue attachments --target <t> --key <KEY-1>`. In Markdown
  under `## Attachments`. `--json`: `attachments` is `{count, more, shown: [{id, name,
  media_type, size, referenced}]}`. **Changed from #714**, which printed each as `name (size
  bytes, author, created)` and gave a list.
- Comment paging (`--comments`, `--comments-offset`) works in every format; the `older:` /
  `newer:` lines carry `--format` when it is not the default. There are no parts or outline.

## Custom fields (`read_fields`)

A target names the custom fields the agent may read (#720); without `read_fields` none is shown.

```yaml
ops: { project: OPS, read_fields: [customfield_10106, Epic Link, Sprint, チーム], fields: [customfield_10106], allow: [read, update] }
```

- An entry is a field's id or its name. A name is looked up in Jira's field list
  (`GET …/field`, on each call that needs it): the name Jira shows, without case, then Cloud's
  untranslated name. Only custom fields (`customfield_<digits>`). A name Jira does not have, one two
  fields have, or two entries for one field refuse the target's `show` and listings with
  `sgw check`, which says which (with the ids where two fields share a name).
- `issue show` (every format) adds `Name: value` after the standard fields. A text field of more
  than one line, or Cloud's rich text, is a block of its own after the description (`## Field:
  Name`; in `text`, `field Name:`), rendered as the description is, in `--json` too. Each listed
  issue adds ` | Name: value` before `[type] summary`; a value longer than 80 characters, with
  `|` or a control character, is only counted (`(103 characters; issue show has it)`, `(4 lines;
  …)`): masking runs after the sidecar, on lines, and a value cut or joined could hide a secret
  from it. `--json`: `custom_fields`, each `id`, `name`, `value`, `text`, and `outside_target` (a
  count) when it named issues outside the target; a listing gives a value of several lines as
  `null`, with the count as its text.
- Values by the field's schema (as remembered; to check on real instances): number, date and text
  as Jira gives them (Cloud's rich text as plain text); an option by its value (`Parent / Child`
  for a cascading one); a person as `name (id)` (Cloud's `accountId`, Data Center's user name); a
  version, group or project by its name; arrays joined with `, `; a sprint as `name (state)`, from
  Cloud's objects or Data Center's `…Sprint@…[…,state=ACTIVE,name=…]` strings; an issue (Epic
  Link, Parent Link) by its key when it is in the target, else `an issue outside the target`. The
  keys are looked up in one search per call (`<target> AND issuekey in (…)`, keys of the target's
  project only, at most 100), each answer held to the target's rule; if Jira refuses it, all are
  counted. Any other object is `(not shown)`. Values are untrusted text, masked like the rest.
- `--field "<name><op><value>"` filters `issue list` and `issue search` on a field the target
  reads (by the name `show` prints, its untranslated name, or its id). Operators: `=` `!=` on
  options, people, sprints, issues and arrays; also `>` `>=` `<` `<=` on numbers and dates; `~`
  only on text. No value: `is EMPTY` (`!=`: `is not EMPTY`). Sent as `cf[<id>] <op> "<value>"`,
  quoted as data (a number unquoted, checked to be one), ANDed after the target's condition. An
  issue value (`--field "Epic Link=OPS-12"`) is read first and held to the target: one outside it,
  excluded or missing is refused alike, and nothing is searched. Anything else wrong (an operator
  the type does not take, a field the target does not read) is refused before the search.
- **Behaviour change:** `issue search --jql` may name system fields and the custom fields the
  target reads, nothing else (#792): a search on a field it hides would tell its values. Each
  field in the condition and in `ORDER BY` is read: one the target reads (by `cf[<id>]`,
  `customfield_<id>`, the name `show` prints, its untranslated name or a JQL clause name Jira
  lists, quoted or not) is sent as `cf[<id>]`; any other custom field is refused before the
  search, in the same words whether Jira has it or not. A target without `read_fields` refuses
  every custom field (Sprint, Epic Link and Rank are custom fields) before Jira is asked. A system
  field passes by its JQL name (sent bare), unless a custom field the target does not read has
  that name too: Jira's field list is read for every `--jql` to know. Also refused: `text` (it
  searches every text field, hidden ones too; name `summary`, `description`, `comment`), `filter`
  (a saved query), a field an app adds (`issueFunction`, `approvals`), an entity property
  (`issue.property[…]`), a function that is not Jira's own (an app's can hold a query in a
  string), a field name with a backslash, a query over 8 KiB or with parentheses more than 32
  deep, and a query the sidecar does not read as JQL (conditions joined by `AND`, `OR`, `NOT` and
  parentheses, each `<field> <operator> <value>`, `IN`, `IS`, `WAS`, `CHANGED`; `&&`, `||` and
  `!` too; only ASCII spaces between words). On a Cloud `--next` page, the fields the agent
  chose (`--jql`, `--field`), sealed in the token, are checked again against the target as it
  is now; a token from before this check is refused.
- `issue search --jql`: a status, priority, issue type or resolution quoted by the name Jira
  shows in the account's language (`status = "<translated name>"`) is sent as its id (#843), as
  `--status` and the other filters already are: Data Center's JQL matches only the untranslated
  name or the id (a translated name is "not a value of the field 'status'"). This holds for `=`,
  `!=`, `IN`, `NOT IN`, `WAS`, `WAS IN` and `CHANGED FROM` / `TO`; a name of several entries (two
  workflows' statuses of one name) goes as all their ids (`=` as `in (…)`). Only the values the
  target reads are looked up, so a status only a hidden issue type has goes as written. Left as
  written: an untranslated name, an id, a bare word, a value with a backslash, other operators
  and fields. A line before `more:` says what went by id. The values are read only when the query
  quotes one; a name Jira gives no untranslated name beside (Data Center's statuses, priorities,
  resolutions) is taken as translated unless the account's `locale` is English (as remembered;
  to check on a real instance, with ids in `WAS` and `CHANGED`). Where Jira does not list a kind
  (a 403 for `/resolution`), its values go as written; where `/myself` does not answer, the
  account is taken as not English. A query that grows past 32 KiB when written so is refused.
- `issue update --set` and `issue create --set` take a custom field by the name Jira shows as well
  as by its id (`--set "Story Points=5"`); the field must be in `fields`, by id. A name for a field
  `fields` does not allow is refused in the same words whether Jira has one or not; a name two
  fields have is refused with the ids `fields` allows. `create --set` does not take `summary`,
  `description` or `labels` (its own options).
- **Behaviour change:** a custom field's value is sent in the shape its type takes (as remembered;
  to check on real instances), by name and by id alike, on Cloud and Data Center. Jira's field list
  is read for every `--set` of a custom field, on Data Center too.

  | Type | `--set` | Sent |
  |---|---|---|
  | number | `Story Points=5` | `5` (not a number: refused) |
  | text, date | `Notes=5`, `Due Day=2026-12-31` | `"5"`, `"2026-12-31"` (Cloud's paragraph field: ADF) |
  | option | `Team=Beta` | `{"value": "Beta"}` |
  | person | `Reviewer=rae` | Cloud `{"accountId": "rae"}`, Data Center `{"name": "rae"}` |
  | version, group | `Release=1.0` | `{"name": "1.0"}` |
  | project | `Home=OPS` | `{"key": "OPS"}` |
  | multi-select, multi-person | `Platforms=Linux`, `Platforms=["Linux", "Mac, Intel"]` | a list of the above, one each (a comma is part of a value) |
  | Epic Link, Parent Link | `Epic Link=OPS-12` | `"OPS-12"`, once read and held to the target as `--field`'s |
  | sprint, other types | `Sprint=2` | JSON when it reads as JSON, else text (as before) |

  No value (`Reviewer=`) sends `null` (clears it), except to a text field. A value that reads as a
  JSON object or list (`Team={"id": "10401"}`) is sent as it is, except to an issue field, which
  takes a key only. Text and dates are always sent as text. **Behaviour change:** `parent`, where
  `fields` names it, is held to the target the same way (a key or `{"key": …}`, sent as
  `{"key": …}`). A `customfield_…` that Jira's field list does not have is refused.
  A cascading select takes JSON (`{"value": "Parent", "child": {"value": "Child"}}`).
- A custom field in `fields` is no longer shown by `issue show` through the generic path (its raw
  value could be an issue key outside the target); name it in `read_fields` to see it.

## Attachments (`issue attachments`, `attachment get`)

#685, on the attachment API Confluence's sidecar uses ([confluence.md](confluence.md)).

- `issue attachments --target <t> --key <KEY-1> [--limit <n>] [--next <n>]` (`read`): a line
  each, `id | media type | size | updated <created> by <name> (<id>) | file name`; 50 a page by
  default, 1 to 100; `more: --next <n>` while there are more. Jira gives every attachment with
  the issue (its `attachment` field), so the sidecar pages them itself: the list is read again
  for each page, and a change between pages can shift it.
- `attachment get --target <t> --key <KEY-1> (--name <file> | --id <id>) [--out <path>]
  [--force]` (`attachment`): text is printed after one line naming it (id, name, size, media
  type), as it is; `--json` gives the whole reply (#745). Anything else is written under
  `~/sekimore-files` (`SEKIMORE_FILES_DIR`), at `--out` inside it or by its name made safe, as
  [Confluence's](confluence.md#attachments) (`[`, `]` and other unsafe characters as `_`), and
  the full path printed. A draw.io file comes as its XML,
  compressed diagrams expanded; `--name Flow` finds `Flow.drawio`. Jira lets an issue have two
  attachments of one name: `--name` is then refused, and `--id` picks one.
- Only the issue's own attachments: the issue is read and held to the target's **reading** rule
  (a write narrowing does not hold an attachment back), and the attachment is looked up in its
  list. An issue outside the target, excluded, or missing, another issue's attachment, and a
  name or id the issue does not have all get one answer, the gateway's
  (`… is refused: what it would act on is not in the target <t>; nothing was done`, 403), and
  nothing is downloaded.
- The download path is made by the sidecar from the id (and, on Data Center, the file name as one
  percent-encoded path segment), never from the `content` link Jira gives:
  Cloud `GET /rest/api/3/attachment/content/{id}?redirect=false`, Data Center
  `GET /secure/attachment/{id}/{name}` (under `path` when set).
- **No redirect is followed.** Cloud is asked for the content itself (`redirect=false`, as
  remembered; to check on a real site). A redirect anyway is refused: to another host, said with
  that host only; to a page of Jira's own (a sign-in page, relative or on its own host), said as
  the credential's.
- A file name of dots only (`.`, `..`) cannot be put in Data Center's path (a URL reads it as a
  step, escaped or not): such an attachment is refused, with nothing asked. Two attachments that
  `--name` would both find (`Flow.drawio` twice for `--name Flow`) take `--id`.
- To check on real instances: whether Data Center takes `%2F` in the name segment, and whether it
  checks the name at all.
- Size: `relay.sidecars.<name>.attachment_max` (20 MiB by default). One listed larger is refused
  before the download; one larger when read is refused while read.
- What comes back is untrusted. Masking (`redact:`) applies to text content: a file returned as
  `text` (a text type, valid UTF-8). **A binary, and text that is not UTF-8, is written as it is,
  unmasked**; its `content_base64` is never run through the masker, which would corrupt it. A
  text file sent as base64 (where escaping it would be larger) is masked only once the gateway
  decodes it (#729).

## Recent change and people

`issue list` and `issue search` take these, in any combination (#673):

| Option | Meaning | JQL added |
|---|---|---|
| `--since <when>` | Changed at or after it, to the minute | `updated >= "-<minutes>m"` |
| `--sort updated` | Newest change first, then by key | `ORDER BY updated DESC, key DESC` |
| `--assignee <who>` | Assigned to them; `none`: to no one | `assignee = …` / `assignee is EMPTY` |
| `--author <who>` | Reported by them | `reporter = …` |
| `--updated-by <who>` | Has a change by them, within `--since` when given | `issue in updatedBy(…[, "-<minutes>m"])` |

- `<when>`: a date (`2026-12-01`, midnight in `--tz`), a date-time with its zone
  (`2026-12-01T09:00+09:00`, `…Z`), or a span back from now (`12h`, `3d`, `2w`). Anything else is
  refused. It is sent as minutes back from now, so the Jira account's time zone plays no part.
- `<who>`: `me`, `none` (`--assignee` only), or the `assignee_id` / `reporter_id` an item shows
  (Cloud: `accountId`; Data Center: the user name). Sent as a quoted JQL string; `me` is
  `currentUser()`, and for `--updated-by` the sidecar's account from `/myself`.
- `--updated-by` is Jira's `updatedBy()`: any change by them, not only the last one. A Jira
  without it refuses the query.
- `--sort updated` with an `ORDER BY` in `--jql` is refused. Without `--sort`, the order is the
  agent's `ORDER BY`, else `updated DESC, key DESC`. An `ORDER BY` of the agent's gets `, key DESC`
  added unless it already orders by `key`, `issuekey` or `id`: issues equal in the order keep one
  order from page to page (#678).
- Jira's search does not say who made the last change.
- With `--next`, give the same options again. A change made while paging can move an issue
  between pages.
- Cloud's token is passed to the agent sealed (AES-256-GCM, a key made from the sidecar's
  credential, bound to the target and the options): Jira's token can carry the query, the target's
  narrowing in it. It holds the first page's query, which the next page is asked with. A token the
  sidecar did not give for this target and these options is refused. Data Center's is the next `startAt`,
  0 to 2147483647 (Jira's own bound).
- A query Jira refuses (400) is answered with a fixed text: Jira's can say that an issue outside
  the target exists. Jira's own words are in the gateway's audit (`api_call`, `detail`).

## Filters

`issue list` and `issue search` also take these (#676), with the options above and with each other.
Each value is sent as a quoted JQL string, ANDed after the target's condition and the agent's
`--jql`; the target's narrowing always applies.

| Option | Meaning | JQL added |
|---|---|---|
| `--status open\|closed\|all\|<name>` | `open` / `closed`: Jira's status categories; another value: a status by name (#694: as a listing shows it, or untranslated) | `statusCategory != Done` / `statusCategory = Done` / `status in (<id>)` |
| `--type <name>` | An issue type, looked up in the project (name, untranslated name or id; else sent quoted, #710) | `issuetype in (<id>)` / `issuetype = "<name>"` |
| `--priority <name>` | A priority, as a listing shows it, or its id | `priority in (<id>)` |
| `--version <name>` | A fix version of the project, or its id | `fixVersion in (<id>)` |
| `--parent <KEY-1>` | Its children (Cloud: also an epic's issues) | `parent = <id>` |
| `--due overdue\|before:<date>` | Due before today in `--tz` / before that day | `duedate < "<date>"` |
| `--label <name>` | A label | `labels = "…"` |
| `--created-since <when>` | Created at or after it | `created >= "-<minutes>m"` |
| `--field "<name><op><value>"` | A custom field the target reads (#720, [above](#custom-fields-read_fields)) | `cf[<id>] <op> "<value>"` |
| `--tz <zone>` | The zone dates are read in: `Asia/Tokyo`, `UTC`, `+09:00` | — |

- The zone: `--tz`, else `relay.sidecars.<name>.timezone`, else UTC. When a date was read in
  another zone than UTC, the message says `dates read in <zone>` before the `more:` line.
  `--since` and `--created-since` are sent as minutes back from now, `--due` as a date, so the Jira
  account's own time zone plays no part.
- `--parent` is read first and held to the target: one outside it, excluded, or missing is refused
  alike, and nothing is searched.
- `--status`, `--type`, `--priority` and `--version` are looked up by id before the search (#694):
  in the project's statuses (`GET …/project/{key}/statuses`), its issue types, the priorities
  (`GET …/priority`) and the project's versions (`GET …/project/{key}/versions`), by the name Jira
  shows in the account's language, else the untranslated one, without case, else (#716) the id
  `meta` prints. So a name printed by a
  listing can be passed back on an instance in any language. Only what the target reads is looked
  in: not an issue type its reading narrowing leaves out, nor a status only such a type has. A name
  not found is refused with the names there are, never Jira's 400. Where Jira gives some of them no
  untranslated name (Data Center's statuses; priorities; versions; Data Center's Jira Software issue
  types such as Story and Epic, #710), a name not found is sent quoted — Jira takes an untranslated
  name — and Jira's 400 for it becomes that same refusal; with other free-form values in the query
  (`--jql`, `--label`, `--updated-by`, a person's id), Jira's 400 is said as any refused query, with
  that refusal as one possible cause. A value that reads as a number
  (`10002`, `+10002`, `10002.0`, `-5`) is looked up as an id (`+10002` and `10002.0` name 10002)
  and, not found, refused before the search, never sent: the excluded type's id, a status only it has, another
  project's version. An issue type the target does not read is refused like a name
  Jira does not have, by its shown or untranslated name. A name Jira knows but the project does not
  use, or the English name of a type the target does not read that Jira gives no untranslated name,
  is sent quoted and lists nothing rather than being refused. Cloud's
  priorities are read from `/priority/search`, page by page (`/priority` where it is missing). A label is sent as it is; if Jira refuses the query, the
  agent is told to check `--label`.
- Sprints are filtered only through `--field` on a sprint field the target reads (`--version` is
  the fix version).
- Each issue prints as one line: `OPS-12 In Progress | High | Ann (acc-1) | due 2026-12-10 | updated
  … | [Task] summary`; `unassigned` when no one is. The item also has `key`, `summary`, `type`,
  `labels`, `status`, `priority`, `assignee`, `assignee_id`, `reporter`, `reporter_id`, `due`,
  `updated` (`--json`; with it the next-page cursor and the zone note are in the `message` field). `issue show` gives the whole issue.

## Target settings

| Key | Meaning | Absent |
|---|---|---|
| `project` | The Jira project key | required |
| `read_types`, `read_labels` | Read only issues of these types / with one of these labels | any |
| `read_exclude_types`, `read_exclude_labels` | Never read these | none |
| `write_types`, `write_labels`, `write_exclude_types`, `write_exclude_labels` | The same, for comment, transition, update and create | any / none |
| `transitions` | The transitions allowed: by name, or by the id of the status a transition leads to (`meta --kind status`; a transition's own id is its workflow's, and means another move in another workflow) | any the workflow offers |
| `fields` | The fields `update` (and `create --set`) may change (`summary`, `description`, `labels`, `priority`, `assignee`, `customfield_…`), by id; `--set` may name a custom one by the name Jira shows | `update` refused |
| `read_fields` | The custom fields the agent may read and filter by, by id or name (#720) | none shown |
| `create_types` | The issue types `create` may make; `create --type` takes the name, the shown name or the id of one | `create` refused |

An exclusion wins over an allow. `project`, `status` and `issuetype` are never updatable.

- **A write is held to the reading narrowing too** (#678, decided 2026-12-02): an issue the target
  does not let the agent read is not commented on, moved, updated or listed for transitions, and
  `create` makes only issues it could read. Where both `read_labels` and `write_labels` (or both
  `…_types`) are set, a write needs a label (type) that is in both; lists with none in common are
  refused when the configuration is loaded. An update may not take an issue out of the target
  (adding an excluded label, removing the one it is narrowed to).
- **Issue types are compared by Jira's id.** The names are looked up in the project's issue types
  (by name, or Cloud's untranslated name), without case, or by id (`read_exclude_types: [10002]`,
  #716), on each call that needs them. A name the
  project does not have — misspelt, renamed, in another language than the sidecar's account — refuses
  every such call instead of excluding nothing; `sgw check` says which, with each type the project
  has and its id (`Task (10001)`). The query and `create` use the id. A type named once by name and once by id is compared as
  written where two lists must have one in common (`read_types` and `write_types`): write it the
  same way in both, or the configuration is refused when loaded. Across the other lists (say
  `read_types: [Task]` and `create_types: [10001]`) `sgw check` refuses it as one type named twice.
- Label names are compared without case, so a name in another case than Jira's still narrows and
  excludes.
- `project` is upper case, as Jira's keys are.

## How it is held to the target

- Search: the agent's JQL is sent as `project = "OPS" AND <read narrowing> AND (<the agent's
  condition>) ORDER BY <its order>`. A query with unbalanced parentheses or an unclosed string is
  refused, and so is one that names a custom field the target does not read (#792,
  [above](#custom-fields-read_fields)). Every issue that comes back is checked again by the gateway.
- An issue is checked where it is at the time of the call: an issue moved to another project
  follows its new project. Before a write, the gateway asks the sidecar where the issue is
  (`/locate`) and refuses one outside the target; the sidecar reads it once more and writes by its
  id. An issue outside the target, one Jira does not show, and a missing one get the same answer;
  what is wrong with the command's own options (`--set`) is said only for an issue in the target.
- `issue show --comments <n>` (0 to 100, 20 by default) shows the last comments; `--comments-offset
  <m>` shows `n` from the `m`-th, counted from the oldest (0). The text says `comments 81-100 of 250,
  oldest first`; the reply ends with `older: --comments-offset …` / `newer: --comments-offset …` when
  there are more (#701). An offset past the last comment is refused with the count and the last
  offset (`--comments-offset 250: OPS-1 has 250 comments; the last is at --comments-offset 249`;
  #710); `0` on an issue without comments shows none.
- Labels (`--label`, `create --label`, `update --set labels=`) are one word each: a label with a
  space is refused before Jira is asked (#700). Every value written into JQL as text is quoted, its
  quotes and backslashes escaped.
- `issue show` refuses an issue outside the target, one Jira does not show, and a missing one with
  the same answer (`OPS-9 is not in the target ops`, #697); `sgw-agent` exits with an error.
- `issue show` prints a field the target names by its name or value; an object without one is
  `(not shown)`, since it can name issues outside the target. `parent`, `subtasks` and
  `issuelinks` in `fields` are not printed that way: they are shown as above, held to the
  target; nor is a `customfield_…` (#720: `read_fields` shows custom fields by their type).
- `sgw check` signs in, then checks each target: its project exists and the sidecar's account sees
  it, every issue type it names (by name or id) is in the project, every `read_fields` entry
  is one custom field (#720), and Jira's field list can be read (#792, for `--jql`).
  `transitions` is not checked: Jira lists transitions per issue, and its workflow API needs an
  administrator.
- What Jira returns is untrusted text; the agent's guide says so.
- The credential is in the secret store, sent with each call, and never reaches dev. The sidecar
  reaches only `host`, through the gateway's 443 passthrough. `host` is reachable from dev too,
  without the credential ([sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars)).

## Known limits (0.3.x)

- **No site behind HTTP Basic auth.** `credentials.basic_username` / `basic_password` (0.3.6+, see
  [docs/redmine.md](redmine.md#a-site-behind-http-basic-auth)) are refused for Jira: its own
  credential takes `Authorization` (a Bearer token on Data Center, Basic email and API token on
  Cloud), the one header a proxy's Basic auth reads. A proxy's 401 (`WWW-Authenticate: Basic`,
  without Atlassian's `X-AREQUESTID`, `X-AUSERNAME`, `X-ASEN` or `X-Seraph-LoginReason`) is still said as the proxy's, not as a refused token. Reach
  the site by a host the proxy does not guard, or have the proxy let `/rest/` through.

- **A query can still tell whether an issue exists.** A search answers Jira's refusal (400) with a
  fixed text, but a condition on a key outside the target (`issuekey = OTHER-5`) may be a 400 when
  the issue does not exist and an empty result when it does. Accepted for 0.3.x.
- **Both narrowings on writes.** Where a target sets both `read_labels` and `write_labels` (or both
  `…_types`), a write needs a label (type) that is in both lists: stricter than "one of each", never
  looser. Lists with none in common are refused when the configuration is loaded.
- **Sprints through `--field` only.** `--version` is the fix version. A sprint is filtered with
  `--field "Sprint=<name>"` on a target that reads the sprint field; a sprint name Jira does not
  know fails the query (Jira's 400, said as any refused query).
- **Issue fields are known by their app.** A custom field is held to the target as an issue only
  when its schema says Epic Link or Parent Link (#720). A field of another app that keeps an
  issue key as plain text is shown as text: leave such a field out of `read_fields`.
- **`--parent` on Data Center** finds sub-tasks only, not an epic's issues (those are linked through
  Jira Software's Epic Link, which is not sent). On Cloud it finds both.

## The Jira API it uses

With `path` set (Data Center only; `path: /jira`), every call below goes under it
(`https://<host>/jira/rest/api/2/…`), `sgw check` included. The sidecar still reaches `host` only.

| | Cloud | Data Center |
|---|---|---|
| Sign-in check; `--updated-by me` | `GET /rest/api/3/myself` (`accountId`) | `GET /rest/api/2/myself` (`name`) |
| A target's project and issue types (`sgw check`; a call whose target names types; `--type`) | `GET /rest/api/3/project/{key}` (`issueTypes`: `id`, `name`, `untranslatedName`) | `GET /rest/api/2/project/{key}` |
| `--status` | `GET /rest/api/3/project/{key}/statuses` (per issue type: `statuses`: `id`, `name`, `untranslatedName`) | the same on `/2` |
| `--priority` | `GET /rest/api/3/priority` (`id`, `name`) | the same on `/2` |
| A resolution quoted in `--jql` (#843) | `GET /rest/api/3/resolution` (`id`, `name`) | the same on `/2` |
| A name in `--jql` with no untranslated name beside (#843) | `GET /rest/api/3/myself` (`locale`) | the same on `/2` |
| `--version` | `GET /rest/api/3/project/{key}/versions` (`id`, `name`) | the same on `/2` |
| `meta --kind component` | `GET /rest/api/3/project/{key}/components` (`id`, `name`) | the same on `/2` |
| Rich-text custom fields (`update` of a `customfield_…`) | `GET /rest/api/3/field` (`schema.custom` `…:textarea`: sent in ADF) | not used |
| `read_fields`; `--set` of a custom field, by name or id (#720) | `GET /rest/api/3/field` (`id`, `name`, `untranslatedName`, `schema`: `type`, `items`, `custom`) | `GET /rest/api/2/field` |
| The issues custom fields name (#720) | `POST /rest/api/3/search/jql` (`<target> AND issuekey in (…)`) | `POST /rest/api/2/search` |
| Show | `GET /rest/api/3/issue/{key}?fields=…` | `GET /rest/api/2/issue/{key}?fields=…` |
| Show: the related issues in the target (50 ids a search, every page, up to 20 requests; the rest are "not looked up", with the search that lists them. The issues custom fields name take up to 20 more, so `issue show` makes at most 40 lookups; a key past them is "an issue not looked up") | `POST /rest/api/3/search/jql` (`<target> AND id in (…)`) | `POST /rest/api/2/search` |
| Comments | `GET /rest/api/3/issue/{id}/comment?startAt&maxResults` | the same on `/2` |
| Attachments, listed (#685) | the issue's `attachment` field (`GET /rest/api/3/issue/{key}?fields=…,attachment`) | the same on `/2` |
| An attachment's bytes (#685) | `GET /rest/api/3/attachment/content/{id}?redirect=false` | `GET /secure/attachment/{id}/{name}` |
| Search, list | `POST /rest/api/3/search/jql` (`jql`, `maxResults`, `fields`, `nextPageToken`) | `POST /rest/api/2/search` (`jql`, `startAt`, `maxResults`, `fields`) |
| Comment | `POST /rest/api/3/issue/{id}/comment` (body in ADF) | `POST /rest/api/2/issue/{id}/comment` (text) |
| Transitions | `GET`, `POST /rest/api/3/issue/{id}/transitions` | the same on `/2` |
| Update | `PUT /rest/api/3/issue/{id}` (`fields`) | the same on `/2` |
| Create | `POST /rest/api/3/issue` (`fields.project.key`, `issuetype.id`, …) | the same on `/2` |
| Auth | `Basic base64(email:api_token)` | `Bearer <personal access token>` |
