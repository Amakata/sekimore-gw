# The Confluence sidecar

*[日本語版](confluence.ja.md)*

> **Experimental in 0.3.x** (Issue #596). Off unless `relay.sidecars.<name>` says `builtin: confluence`.

A built-in command sidecar ([protocol](sidecar-protocol.md#built-in-sidecars)): the agent reads
Confluence pages, comments on them, creates and updates them, in the spaces the project names. Confluence Cloud and
Data Center; the agent's commands are the same for both.

- The credential stays in the secret store. It never reaches dev.
- The gateway decides which space and which action. It checks where each page is, and leaves out
  or refuses anything outside the target.
- What the agent reads is untrusted text. Its guide says so.

## Try it

1. `config.yml`: the host, the sidecar, and a target per space.

   ```yaml
   allow_domains:
     - example.atlassian.net
   domain_handlers:
     example.atlassian.net:
       handler: https-relay
   relay:
     sidecars:
       confluence:
         builtin: confluence
         socket: /run/sekimore-sidecars/confluence.sock
         resources: [confluence]
         host: example.atlassian.net
         deployment: cloud                 # or datacenter
         # path: /confluence               # Data Center under a context path
         credentials:                      # Cloud
           email: "{confluence/email}"
           api_token: "{confluence/api_token}"
         # credentials: { token: "{confluence/token}" }   # Data Center
     project:
       permissions:
         confluence:
           handbook:                       # what the agent calls it: --target handbook
             space: HB
             read:
               exclude: { trees: [123456, Archive/HR], labels: [secret] }
             write:
               trees: [777]
             body:
               allow: [info, note, code, mermaid]
               mermaid: { macro: mermaid-cloud }   # what the instance draws Mermaid with
             allow: [read, comment, create, update]
   ```

2. The credential, on the host.

   ```sh
   sgw var set confluence/email --secret
   sgw var set confluence/api_token --secret     # Data Center: sgw var set confluence/token --secret
   ```

3. `docker-compose.relay.yml`, beside `sekimore-github`. The image is the gateway's.

   ```yaml
   services:
     sekimore-confluence:
       image: ghcr.io/amakata/sekimore-gw:<the gateway's version>
       entrypoint: [sekimore-relay, sidecar, confluence, --name=confluence,
                    --socket=/run/sekimore-sidecars/confluence.sock, --via=sekimore-gw]
       depends_on: [sekimore-gw]
       networks: { internal-net: {} }
       volumes: [sekimore-sidecars:/run/sekimore-sidecars]
       cap_drop: [ALL]
       security_opt: ["no-new-privileges:true"]
       read_only: true
       restart: unless-stopped
   ```

4. Apply it, and check the credential.

   ```sh
   sgw recreate
   sgw check            # sidecar confluence:  OK — example.atlassian.net (cloud) takes the credential: …
   ```

5. In dev:

   ```sh
   sgw-agent confluence targets
   sgw-agent confluence page list --target handbook
   sgw-agent confluence page search --target handbook --text "release process"
   sgw-agent confluence page show --target handbook --page 123
   sgw-agent confluence page comment --target handbook --page 778 --text "Checked: still accurate."
   sgw-agent confluence page create --target handbook --parent 777 --title "Notes" --body "<p>Hello</p>"
   sgw-agent confluence page show --target handbook --page 778 --storage     # its storage form and version
   sgw-agent confluence page update --target handbook --page 778 --version 3 --body "<p>New text</p>"
   ```

## Commands

| Command | Permission |
|---|---|
| `page show --page <id> [--offset <n>] [--max <n>] [--outline]` — a page as text, 30000 characters at a time (`--max` up to 200000); the reply gives its `size`, and the message the `--offset` of the next part. `--outline`: its headings (`h1`–`h6`, at most 500), each with the offset it starts at. A part carries `complete: false`; compare `version` across parts. `--storage` is cut the same way: join every part before sending it back as `--body` | `read` |
| `page list [--under <id>] [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` — words, `"a phrase"`, `word*`; other query syntax counts as spaces, and a quote without its pair is refused | `read` |
| `page children --under <id>` — the direct children, each with how many it has | `read` |
| `page tree [--under <id>] [--depth <n>]` — an indented tree, 3 levels by default (at most 6); a deeper branch folded as `… (N children)`. Without `--under`: from the space's top, or the target's trees. `sgw-agent` prints the tree; `--json` prints the items (`id`, `title`, `depth`, `children`, `line`, and `path`: the titles from the top of the tree joined by `/`, which a target's `trees` takes); with `--json` the next-page cursor and any note are in the `message` field | `read` |
| `page show --page <id> --storage` — its storage form, to edit | `read` |
| `page comment --page <id> --text <text>` — plain text, a paragraph per line | `comment` |
| `page create --title <t> --body <storage> [--parent <id>]` | `create` |
| `page update --page <id> --body <storage> [--title <t>] [--version <n>]` — `--version` refuses it if the page changed | `update` |

Each permission is granted on its own, per target (`allow`).

## Recent change and people

`page list` and `page search` take these, in any combination (#673):

| Option | Meaning | CQL added |
|---|---|---|
| `--since <when>` | Changed at or after it, to the minute | `lastmodified >= now("-<minutes>m")` |
| `--sort updated` | Newest change first | `order by lastmodified desc` |
| `--author <who>` | Created by them | `creator = …` |
| `--updated-by <who>` | Has a change by them: created or edited it, at any time (not only the last change, and not bounded by `--since`), as Jira's `updatedBy()` | `contributor = …` |

- `<when>`: a date (`2026-12-01`, midnight in `--tz`: `Asia/Tokyo`, `+09:00`; default the sidecar's `timezone`, else UTC; the message then says `dates read in <zone>`), a date-time with its zone
  (`2026-12-01T09:00+09:00`, `…Z`), or a span back from now (`12h`, `3d`, `2w`). Anything else is
  refused. It is sent as minutes back from Confluence's now, so the account's time zone plays no
  part.
- `<who>`: `me` (`currentUser()`) or the `author.id` / `updated_by.id` an item shows (Cloud: the
  `accountId`; Data Center: the user name), sent as a quoted CQL string.
- Without `--sort`, a list is by title and a search by relevance, as before.
- Each page prints as one line: `id | space | updated <when> by <name> (<id>) | title`. `--json` prints every field: `updated`, `updated_by` and `author` (`{id, name}`), `space`, `parent`, `labels`, `line`.
- The target's narrowing is always in the query; these only narrow further.
- With `--cursor`, give the same options again. A page changed while paging can move in the
  order.

## Targets

A target is one space. Its keys:

| Key | Meaning |
|---|---|
| `space` | The space key |
| `read.trees` | Only these page trees (a page and everything under it). Default: the whole space |
| `read.labels` | Only pages with one of these labels |
| `read.exclude.trees`, `read.exclude.labels` | Never these. An exclusion wins, for reading and writing |
| `write.trees`, `write.labels` | Where a comment, a new page (by its parent) or an update may go. Default: `read.trees`, `read.labels` |
| `write.exclude.trees`, `write.exclude.labels` | Never written, still readable |
| `write.own_pages_only` | `true`: update only pages the credential's account created |
| `body.allow` | What a created or updated page may contain, below |
| `body.mermaid.macro` | The macro Mermaid is written as: an app's (`mermaid-cloud`, …), or `code` for a code block |

- A tree is a page id or a title:
  - a number is a page id, the number in the page's URL: `123456`
  - a string is a title, `Onboarding`, or a title path, `Guides/Onboarding`: each part the
    parent of the next, the last the page. All digits in quotes is a title too: `"2026"`
  - a title holding `/` is read both as a title and as a path; when both name a page and not the
    same one, it is ambiguous and does not resolve. A title written twice in the space does not
    resolve either
  - `sgw-agent confluence page tree --json` gives each page's `path`, to copy
- Titles are resolved to page ids on a target's first call after the gateway starts, and on each
  `sgw check`, which shows each title → id and fails when one does not resolve. The rules hold
  the ids. When every title resolved, the answer is kept until the gateway restarts: a page
  renamed or moved meanwhile keeps its tree by its id. While one does not resolve, the target's
  titles are resolved again on each call.
- A page the credential's account cannot see does not resolve: excluding a restricted page by
  title closes the target. Write such a page by id.
- A title that does not resolve:
  - in `read.trees` or `write.trees`: the target is narrowed without it; when it names no other
    tree, nothing is read (or written)
  - in `read.exclude.trees`: nothing on the target is read or written until it is fixed. An
    exclusion never lapses
  - in `write.exclude.trees`: nothing on the target is written until it is fixed
  - the agent is told the target is closed, not which title; the audit (`target_closed`,
    `target_unresolved`) and `sgw check` say which
- YAML reads `0123` (a leading zero) as a string: a title, not page 123
- A page is checked where it is at the time of the call: a page moved under an excluded tree is
  excluded.
- An excluded page is refused by id (the same refusal as a page that does not exist), left out of
  lists and searches, and not readable through another page: a page is read in storage format
  only, where an include is the other page's title, not its text. There is no export or
  attachment command.
- A write goes only where reading is allowed too. The sidecar checks the page again just before
  it writes. A new page without `--parent` goes to the space's top, which `write.trees` excludes.

## Page bodies

`--body` is storage format. The sidecar parses it and refuses it whole — never strips — when it
holds anything `body.allow` does not name. What is sent is the body as parsed, so Confluence gets
exactly what was checked.

| In `body.allow` | Lets a body hold |
|---|---|
| a macro name (`info`, `code`, `expand`, …) | that macro |
| `*` | the instance's own macros that show only what the body holds: `anchor`, `code`, `column`, `details`, `excerpt`, `expand`, `info`, `noformat`, `note`, `panel`, `section`, `status`, `tip`, `toc`, `toc-zone`, `warning`. Any other, an app's included, has to be named |
| `mention` | `ri:user`, a mention: Confluence mails whoever it names |
| `mermaid` | a Mermaid diagram: the agent writes `<ac:structured-macro ac:name="mermaid">` with the source in `ac:plain-text-body`; the sidecar writes `body.mermaid.macro` |
| `include` | `include` / `excerpt-include` of a page in the same space that the target may read. Anything else is refused |
| `image`, `attachment` | `ac:image`; the page's own attachments (another page's never) |
| `link-out` | links to other spaces and to URLs (`https://`, `http://`, `mailto:`) |

- Always allowed: plain formatting (paragraphs, headings, lists, tables, emphasis, code), links to
  pages in the same space, `#anchor` links, task lists, layouts, and what the editor writes on
  them: `local-id`, `ac:local-id`, `data-table-width`, `data-layout`, `data-highlight-colour`,
  and `style` with alignment, size, colour and emphasis properties (no `url()` or other function
  but `rgb()`), and every HTML 4 named entity (`&eacute;`).
- Not by `*`, among others: HTML and script macros (`html`, `html-include`, `iframe`, `widget`,
  …), `unmigrated-wiki-markup` (wiki markup, which can hold any of them), macros that show other
  pages, their properties, tasks, people or labels (`children`, `pagetree`, `content-by-label`,
  `detailssummary`, `tasks-report-macro`, `contributors`, `listlabels`, `index`, …) or
  attachments (`viewfile`, `attachments`, …), and macros the server fetches for (`rss`, `jira`).
  Naming one allows it; the target does not follow what it shows.
- Refused whatever the settings: `<script>` and any element not listed, event attributes
  (`onclick`), an attribute written twice, `javascript:` links, comments, unknown entities,
  unbalanced tags.
- A target narrowed by label (`read.labels`, `write.labels`) creates no page: a new page has no
  labels and would fall outside the target.

## What it calls

| | Cloud | Data Center |
|---|---|---|
| A page | `GET /wiki/api/v2/pages/{id}[?body-format=storage]`, `GET /wiki/api/v2/pages/{id}/ancestors`, `GET /wiki/api/v2/pages/{id}/labels`, `GET /wiki/api/v2/spaces/{id}` | `GET /rest/api/content/{id}?expand=space,ancestors,metadata.labels,version,history[,body.storage]` |
| List, search | `GET /wiki/rest/api/content/search?cql=…&expand=space,ancestors,metadata.labels,version,history` | `GET /rest/api/content/search?…` (the same) |
| Children, tree | the search with `parent in (…)`, a level at a time; the space's top: `GET /wiki/api/v2/spaces/{id}/pages?depth=root` | `GET /rest/api/content/{id}/child/page?expand=…`, a page at a time (no CQL); the space's top: `GET /rest/api/space/{key}/content/page?depth=root` |
| Comment | `POST /wiki/api/v2/footer-comments` | `POST /rest/api/content` (`type: comment`) |
| Create | `GET /wiki/api/v2/spaces?keys=…`, `POST /wiki/api/v2/pages` | `POST /rest/api/content` (`type: page`) |
| Update | `PUT /wiki/api/v2/pages/{id}` (no parent or space sent) | `PUT /rest/api/content/{id}` (the same) |
| An include's page | `GET /wiki/api/v2/pages?space-id=…&title=…&status=current` | `GET /rest/api/content?type=page&spaceKey=…&title=…` |
| Own pages | `authorId` against `accountId` of the current user | `history.createdBy.userKey` against `userKey` |
| `sgw check` | `GET /wiki/rest/api/user/current` | `GET /rest/api/user/current` |
| A tree by title | `GET /wiki/api/v2/pages?space-id=…&title=…`, a path's page by id | `GET /rest/api/content?spaceKey=…&title=…`, a path's page by id |

Data Center is reached at the root of `host` (`https://<host>/rest/api/…`), or under `path` when
it is set (`path: /confluence`: `https://<host>/confluence/rest/api/…`, `sgw check` included).
`path` narrows where on `host` the calls go; the gateway still lets the sidecar reach `host` only.
Cloud has no `path`.

A page's ancestors and labels count only where the target looks at them: trees (`trees`,
`exclude.trees`) need the ancestors, labels (`labels`, `exclude.labels`) the labels. A search
result without what its target needs (absent, or with a next page of it) is read by id, as
`page show` reads it. A page still not read whole is left out. A target with neither, only
`space`, needs neither.

A page of results that were all left out says how many, and the `--cursor` to go on with.

`page children` and `page tree` show and count only pages in the target, and do not follow a page
that is outside it; a page found only under one (a label its parent lacks) is in `page list`. One
call makes at most 50 reads on Cloud and 150 on Data Center, which reads a page's children a page
at a time, so a wide tree stops sooner there. A larger tree shows `… (not read)` where it stopped
and says which branch to show with `--under`.
