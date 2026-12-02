# The Confluence sidecar

*[日本語版](confluence.ja.md)*

> **Experimental in 0.3.x** (Issue #596). Off unless `relay.sidecars.<name>` says `builtin: confluence`.

A built-in command sidecar ([protocol](sidecar-protocol.md#built-in-sidecars)): the agent reads
Confluence pages and comments on them, in the spaces the project names. Confluence Cloud and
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
               exclude: { trees: ["123456"], labels: [secret] }
             write:
               trees: ["777"]
             allow: [read, comment]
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
   ```

## Commands

| Command | Permission |
|---|---|
| `page show --page <id>` — a page as text | `read` |
| `page list [--under <id>] [--label <l>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [--limit <n>] [--cursor <c>]` | `read` |
| `page comment --page <id> --text <text>` — plain text, a paragraph per line | `comment` |

Each permission is granted on its own, per target (`allow`). Create and update come later.

## Targets

A target is one space. Its keys:

| Key | Meaning |
|---|---|
| `space` | The space key |
| `read.trees` | Only these page trees (a page and everything under it). Default: the whole space |
| `read.labels` | Only pages with one of these labels |
| `read.exclude.trees`, `read.exclude.labels` | Never these. An exclusion wins, for reading and writing |
| `write.trees`, `write.labels` | Where a comment may go. Default: `read.trees`, `read.labels` |
| `write.exclude.trees`, `write.exclude.labels` | Never written, still readable |

- A page id is the number in the page's URL. Page ids are written as strings: `["123456"]`.
- A page is checked where it is at the time of the call: a page moved under an excluded tree is
  excluded.
- An excluded page is refused by id (the same refusal as a page that does not exist), left out of
  lists and searches, and not readable through another page: a page is read in storage format
  only, where an include is the other page's title, not its text. There is no export or
  attachment command.
- A write goes only where reading is allowed too. The sidecar checks the page again just before
  it writes.

## What it calls

| | Cloud | Data Center |
|---|---|---|
| A page | `GET /wiki/api/v2/pages/{id}[?body-format=storage]`, `GET /wiki/api/v2/pages/{id}/ancestors`, `GET /wiki/api/v2/pages/{id}/labels`, `GET /wiki/api/v2/spaces/{id}` | `GET /rest/api/content/{id}?expand=space,ancestors,metadata.labels,version,history[,body.storage]` |
| List, search | `GET /wiki/rest/api/content/search?cql=…&expand=space,ancestors,metadata.labels,version` | `GET /rest/api/content/search?…` (the same) |
| Comment | `POST /wiki/api/v2/footer-comments` | `POST /rest/api/content` (`type: comment`) |
| `sgw check` | `GET /wiki/rest/api/user/current` | `GET /rest/api/user/current` |

Data Center is reached at the root of `host` (`https://<host>/rest/api/…`). An instance under a
context path (`/confluence`) is not supported yet.

A page whose ancestors or labels do not come back whole (a next page of them) is placed nowhere,
and left out.
