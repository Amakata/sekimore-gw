# The Confluence sidecar

*[日本語版](confluence.ja.md)*

> **Experimental in 0.3.x** (Issue #596). Off unless `relay.sidecars.<name>` says `plugin: confluence`. `builtin: confluence`, its older spelling, and a Confluence service written by hand into `docker-compose.relay.yml` or `compose.local.yml` still work in 0.3.x but are **deprecated and removed in 0.4.0** (use `sgw plugin install confluence`); `sgw check` and `sgw verify` warn and print what to write instead.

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
         plugin: confluence                       # socket and resources: the plugin's own (#743)
         # optional: true                     # 0.3.4+: only some people use it (docs/sidecar-protocol.md)
         host: example.atlassian.net
         deployment: cloud                 # or datacenter
         # attachment_max: 20971520        # the largest attachment returned, bytes (20 MiB)
         # path: /confluence               # Data Center under a context path
         # rate: { per_second: 10, burst: 20 }  # calls to Confluence (default; 429s: docs/sidecar-protocol.md)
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
             allow: [read, attachment, comment, create, update]
   ```

2. The credential, on the host.

   ```sh
   sgw var set confluence/email --secret
   sgw var set confluence/api_token --secret     # Data Center: sgw var set confluence/token --secret
   ```

3. The plugin: its service, in sgw's `.devcontainer/docker-compose.plugins.yml`, on the gateway's
   image and version:

   ```sh
   sgw plugin install confluence
   ```

   It says what it installed, that it is not running yet, and the steps left (no `config.yml`
   lines once step 1 is done), ending with `sgw plugin list`, which says whether it runs and
   whether dev has picked it up. Do not write the service into `docker-compose.relay.yml` (sgw's,
   rewritten by `sgw update`) or `compose.local.yml`. Set up by hand before `sgw plugin`:
   `sgw plugin list` names the command to run and the `socket:` to change.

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
   sgw-agent confluence page show --target handbook --page 778 --format raw  # its storage form and version
   sgw-agent confluence page update --target handbook --page 778 --version 3 --body "<p>New text</p>"
   sgw-agent confluence page attachments --target handbook --page 123
   sgw-agent confluence attachment get --target handbook --page 123 --name "Login flow"     # a draw.io diagram, as XML
   sgw-agent confluence attachment get --target handbook --page 123 --name shot.png --out shot.png
   ```

## Commands

| Command | Permission |
|---|---|
| `page show --page <id> [--format markdown\|text\|raw] [--offset <n>] [--max <n>] [--outline]` — a page as Markdown (the default), plain text, or raw storage format ([Formats](#formats)), 30000 characters at a time, offsets in the format shown (`--max` up to 200000); the reply gives its `size`, and the message the `--offset` of the next part. `--outline`: its headings (`h1`–`h6`), each with the offset it starts at, 500 at a time: `--outline --offset <n>` lists those from offset n, and the message gives the offset the next ones start at. A part carries `part: true` (never a body to send back on its own); `complete` is `false` while more remains, `true` on the whole page and on the last part; compare `version` across parts. `raw` is cut the same way: join every part before sending it back as `--body`. Without `--json` the text follows one line, `<id>  <title>  (v<version>, <size> characters, complete)`, or for a part `(v<version>, part: characters <from> to <to> of <size>)`, `complete` on the last (#745); `--json` has every field (`parent`, `labels`, `space`, `attachments`, …) | `read` |
| `page list [--under <id>] [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` — words, `"a phrase"`, `word*`; other query syntax counts as spaces, and a quote without its pair is refused. A `*` right after a Japanese, Chinese or Korean word matches nothing (Confluence's search splits such text into characters), and a full-width `＊` is no wildcard: search for the word, or a phrase; an empty result says so | `read` |
| `page children [--under <id>] [--cursor <c>]` — the direct children (without `--under`, the space's top pages, where the target names no trees), each with how many it has; a line each, `id title (N children)`. As many as one call reads; the message gives `--cursor` for the rest | `read` |
| `page tree [--under <id>] [--depth <n>]` — an indented tree, 3 levels by default (at most 6); a deeper branch folded as `… (N children)`. Without `--under`: from the space's top, or the target's trees. `sgw-agent` prints the tree; `--json` prints the items (`id`, `title`, `depth`, `children`, `line`, and `path`: the titles from the top of the tree joined by `/`, which a target's `trees` takes); with `--json` the next-page cursor and any note are in the `message` field | `read` |
| `page show --page <id> --format raw` — its storage form, to edit (`--storage` is the same) | `read` |
| `page attachments --page <id> [--limit <n>] [--cursor <c>]` — a page's attachments, a line each: `id \| media type \| size \| updated <when> by <who> \| file name`; 50 at a time (at most 100) | `read` |
| `attachment get --page <id> (--name <file> \| --id <id>) [--out <path>] [--force]` — one attachment of that page: text is printed, anything else needs `--out` ([Attachments](#attachments)) | `attachment` |
| `page comment --page <id> --text <text>` — plain text, a paragraph per line | `comment` |
| `page create --title <t> --body <storage> [--parent <id>]` | `create` |
| `page update --page <id> --body <storage> [--title <t>] [--version <n>]` — `--version` refuses it if the page changed | `update` |

To take a permission off every target at once, deny it project-wide as `confluence:<permission>` (`deny: [confluence:comment]` under `relay.project.permissions`). A plugin instance is named by its own name (`confluence-legacy:comment`), and the deny reaches that instance's targets alone. `whoami` leaves it out, and a call is refused (403) naming the deny (#849).

Each permission is granted on its own, per target (`allow`). A change to a target (`allow`, `deny`, its settings) or to any other relay setting is read by the gateway when it starts: run `sgw restart` (or `sgw recreate`). `sgw restart --sidecars` does not apply it.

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
- `--next` is the same as `--cursor` (#844), as Jira's lists continue; the message still says
  `--cursor`. `--id` is the same as `--page` where it names the page (`page show`, `page
  attachments`, `page comment`, `page update`; not `attachment get`, where `--id` is the
  attachment's), and as `--under` of `page children`.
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

- A tree is a page id or a title path:
  - a number is a page id, the number in the page's URL: `123456`
  - a string is a title path: `Onboarding`, or `Guides/Onboarding`, the first a page in the
    space and each next one a child of the one before. All digits in quotes is a title: `"2026"`
  - `/` always separates. A title holding `/` is written `\/`, and `\` as `\\`:
    `"Plans/Q1\\/Q2"` in YAML's double quotes (`'Plans/Q1\/Q2'` in single quotes)
  - a title is matched exactly as written: case, and spaces too (write no space around `/`). Two
    pages with the title at the same place do not resolve, nor does a title more than 250 pages
    of the space share (each is read back); name such a page by its id
  - `sgw-agent confluence page tree --json` gives each page's `path`, escaped, to copy
- Titles are resolved to page ids when the gateway starts — a target is closed until it has
  been — then on a call every 10 minutes (every minute while one does not resolve), and on each
  `sgw check`, which shows each title → id and fails when one does not resolve. The rules hold
  the ids.
- What an exclusion, or where writing may go (`write.trees`, or `read.trees` without it),
  resolved to is kept in the gateway's `/data` (`resolved-names.json`), from the start and from
  `sgw check`. A record that cannot be read or written closes the target; `sgw check` says why
  (move the file aside to start it again). When a title later names another page (renamed,
  moved, or another page given its title):
  - an exclusion excludes the page it named before as well as the new one
  - a tree writing goes to is not written to (the target is narrowed without it)
  - `sgw check` fails and says which, and the audit has `target_changed`, until `config.yml`
    names it another way (its id, or another title)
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
  only, where an include is the other page's title, not its text. Its attachments are neither
  listed nor fetched, by id or by name, with the same refusal. There is no export command.
- A write goes only where reading is allowed too. The sidecar checks the page again just before
  it writes. A new page without `--parent` goes to the space's top, which `write.trees` excludes.

## Attachments

#685. Listing them needs `read`; fetching one needs `attachment`, off unless the target's `allow`
names it.

- `attachment get` looks for the attachment among that page's own (by `--id`, or `--name`
  exactly, else `--name` with `.drawio` after it) and downloads it by the page and its name.
  Another page's attachment, one not there, and any attachment of a page outside the target or
  not there get one answer: the target's refusal (403), in the same words. `page show` of a page
  that moved out of the target since it was located answers the same (it was a 404 before).
- At most `relay.sidecars.<name>.attachment_max` bytes (default 20 MiB, at most 23 MiB); one
  larger is refused (413), before the download when the listing says its size.
- Text (a text media type or extension, valid UTF-8) comes as `text`; anything else as
  `content_base64`. `sgw-agent` prints text: one line naming it (`<id>  <name>  (<size> bytes,
  <media type>)`), then the file as it is; `--json` gives the whole reply (#745). Anything else
  it saves under `~/sekimore-files`, by its name made safe or at `--out <path>` inside that
  directory, never over an existing file without `--force`, and prints the full path. The name
  made safe: its last part after any `/` or `\`; letters, digits, `.`, `-`, `_` and spaces kept,
  anything else (`[`, `]`, `:`, …) as `_`; no leading `.` or `-`; at most 200 characters
  (`shot [1].png` is saved as `shot _1_.png`). Nothing is written elsewhere, the workspace
  included.
- A download Confluence redirects is not followed: to another host, the error names the host;
  to a page of its own (a sign-in page), it says to check the credential.
- A draw.io file (`application/vnd.jgraph.mxfile`, `.drawio`, or `<mxfile` content) comes as its
  XML with compressed diagrams expanded (`drawio: expanded`), so shapes, edges and labels can be
  read. The draw.io macro names its diagram without the extension: `[drawio: Login flow]` in
  `page show` is `attachment get --name "Login flow"`.
- Content is whatever was uploaded: untrusted, like page text.

`page show` (Markdown and text) ends with what is attached:

```text
Attachments: 4
- Login flow | application/vnd.jgraph.mxfile | 2210 bytes | referenced
- notes.md | text/markdown | 7 bytes
…
5 more: page attachments --target handbook --page 123
```

The first 20, `referenced` where the page's own text uses it (an image, a link, a draw.io macro).
When the list cannot be read, one line says so, and the page is still shown. The list is read
again with each part of a page shown in parts: if attachments changed meanwhile, the `size` does
too; compare `size` and `version` across parts. The item carries the
same as `attachments` (`count`, `more`, `shown`).

Markdown also shows where things point: a link as `[text](page: <title>, id <id>)`,
`[text](attachment: <file>)` or `[text](<address>)`; an image as `![name](attachment: <file>)` or
`![image](<address>)`.

**A page is named only inside the target** (#714). The pages a body names — by `ri:page`, by an
address of this site (`…/pages/<id>/…`, `pageId=<id>`, `/display/<space>/<title>`), or in a
macro's parameters — are looked up, every one, in the body's order (#827). One inside the target
shows its title and id; any other (outside or excluded, in another space, a blog post, not there,
or whose lookup failed) shows its link text and `(page outside the target)`, with nothing of its
title, id or address. A file of such a page is `(a file of a page outside the target)`. The
lookups stop after 30 seconds or 200 pages, or when Confluence asks to slow down (429): a page not looked up
then shows `(page not looked up)`, with nothing of it either; `--format raw` has every link as the page writes it. In plain text the same: a page inside shows its title. `raw` is the storage as it is.

Macros described by an allowlist of their parameters, in Markdown and text:

| Macro | Shown |
|---|---|
| `jira` | `[jira: <key>]`, `[jira: jql=<query>]` |
| `status` | `[status: <title> (<colour>)]` |
| `children`, `subpage_list` | `[child pages: page children --target <t> --under <id>]` (this page, or the one it names when inside) |
| `pagetree` | `[page tree: page tree --target <t> [--under <id>]]` |
| `recently-updated` | `[recently updated pages: page list --target <t> --sort updated]` |
| `view-file`, `image` | `[view-file: <file>]`; another page's only when inside the target |
| `drawio`, `drawio-sketch` | `[drawio: <diagram>]` |
| `mermaid`, `mermaid-cloud`, `mermaid-macro`, `mermaid-diagram` | a `mermaid` block of its source; else the file it names |
| any other | `[name]`; the pages its parameters name as above (`[include: page outside the target]`) |

Markdown escapes the page's text where it would be read as markup: `<` as `&lt;`, a line's leading
`#` or `>`, and `[ ] ( )` in a link's text and target (not inside code). Control characters,
bidirectional overrides and invisible marks are left out of Markdown and text (not of `raw`,
which is sent back as `--body`). A table shows at most 64 columns; lists indent at most 10 levels
and quotes nest 5; Markdown larger than four times the storage (and 64 KiB) is cut, and says so.

A Mermaid app that keeps its source in an attachment shows the file in its parameters; fetch it
with `attachment get`. Reading the source in place of the macro (`body.mermaid` for reading) is
not done yet: where an app keeps it has to be checked on a real instance.

## Formats

#714. `page show --format`:

| Format | |
|---|---|
| `markdown` (default) | GitHub-flavoured Markdown: headings; nested and numbered lists, task lists as `- [ ]` / `- [x]`; `**bold**`, `*italic*`, `~~strike~~`, `` `code` ``; links and images as above; tables as GFM tables, the first row the header (merged cells noted under the table); `code` / `noformat` fenced, with its language; `info`, `note`, `tip`, `warning`, `panel`, `expand` as quotes, their kind and title first; a Mermaid macro with its source as a `mermaid` block; `[drawio: <name>]`; any other macro as `[name]` and what it holds |
| `text` | plain text: headings as `#`, list items as `- `, a table row on one line, cells between `\|` and a cell's paragraphs joined with ` / ` (so a masked column stays a column), a macro as `[name]` |
| `raw` | the storage format, as `storage` in the reply, to edit and send back (`--storage` is the same) |

All are made from the storage format only, never the rendered (export) view: that would bring an
included page in, an excluded one too. An include is the other page's title, never its text.
`--offset`, `--max`, `complete`, `--outline` (the headings and where each starts) and `--json` work
with every format; offsets count characters of the format shown. Markdown and text end with the
attachments; raw does not.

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
| A tree by title | `GET /wiki/api/v2/pages?space-id=…&title=…`, each match read back by id | `GET /rest/api/content?spaceKey=…&title=…`, each match read back by id |
| Attachments (#685) | `GET /wiki/api/v2/pages/{id}/attachments?limit=…[&cursor=…]` | `GET /rest/api/content/{id}/child/attachment?limit=…&expand=version,container[&start=…]` |
| An attachment's bytes | `GET /wiki/download/attachments/{page}/{name}` (no redirect followed) | `GET /download/attachments/{page}/{name}` |

Data Center is reached at the root of `host` (`https://<host>/rest/api/…`), or under `path` when
it is set (`path: /confluence`: `https://<host>/confluence/rest/api/…`, `sgw check` included).
`path` narrows where on `host` the calls go; the gateway still lets the sidecar reach `host` only.
Cloud has no `path`.

A site behind HTTP Basic auth at a proxy is not reached: `credentials.basic_username` /
`basic_password` (0.3.6+, [docs/redmine.md](redmine.md#a-site-behind-http-basic-auth)) are refused
for Confluence, whose own credential takes `Authorization` (a Bearer token on Data Center, Basic
email and API token on Cloud), the one header a proxy's Basic auth reads. A proxy's 401
(`WWW-Authenticate: Basic`, without Atlassian's `X-AREQUESTID`, `X-AUSERNAME`, `X-ASEN` or `X-Seraph-LoginReason`) is said as the proxy's, not as a
refused token.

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
and says which branch to show with `--under`. `page children` is not cut (#827): it lists as many
children as its reads reach and gives a `--cursor` for the rest, so a page with any number of
children is listed whole over several calls; without `--under` it lists the space's top pages
the same way.
