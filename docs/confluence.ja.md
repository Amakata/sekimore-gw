# Confluence サイドカー

*[English](confluence.md)*

> **0.3.x では試験的な機能**（Issue #596）。`relay.sidecars.<name>` に `builtin: confluence` と書かない限り動かない。

ゲートウェイのイメージに組み込まれたコマンドサイドカー（[プロトコル](sidecar-protocol.md#built-in-sidecars)）。
AI はプロジェクトが指定したスペースで、Confluence のページを読み、コメントを書く。
Confluence Cloud と Data Center の両方に対応し、AI が使うコマンドはどちらでも同じ。

- 認証情報はシークレットストアに置く。dev には届かない
- どのスペースで何をしてよいかはゲートウェイが決める。ページの場所を確かめ、対象の外のものは除くか拒否する
- AI が読む本文は信用できないテキストとして扱う。AI 向けのガイドにもそう書いてある

## 試し方

1. `config.yml` にホスト、サイドカー、スペースごとの対象を書く。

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
         deployment: cloud                 # または datacenter
         credentials:                      # Cloud
           email: "{confluence/email}"
           api_token: "{confluence/api_token}"
         # credentials: { token: "{confluence/token}" }   # Data Center
     project:
       permissions:
         confluence:
           handbook:                       # AI が指定する名前: --target handbook
             space: HB
             read:
               exclude: { trees: ["123456"], labels: [secret] }
             write:
               trees: ["777"]
             allow: [read, comment]
   ```

2. ホストで認証情報を入れる。

   ```sh
   sgw var set confluence/email --secret
   sgw var set confluence/api_token --secret     # Data Center: sgw var set confluence/token --secret
   ```

3. `docker-compose.relay.yml` の `sekimore-github` の隣に足す。イメージはゲートウェイと同じ。

   ```yaml
   services:
     sekimore-confluence:
       image: ghcr.io/amakata/sekimore-gw:<ゲートウェイの版>
       entrypoint: [sekimore-relay, sidecar, confluence, --name=confluence,
                    --socket=/run/sekimore-sidecars/confluence.sock, --via=sekimore-gw]
       networks: { internal-net: {} }
       volumes: [sekimore-sidecars:/run/sekimore-sidecars]
       cap_drop: [ALL]
       security_opt: ["no-new-privileges:true"]
       read_only: true
       restart: unless-stopped
   ```

4. 反映して、認証情報を確かめる。

   ```sh
   sgw recreate
   sgw check            # sidecar confluence:  OK — example.atlassian.net (cloud) takes the credential: …
   ```

5. dev で:

   ```sh
   sgw-agent confluence targets
   sgw-agent confluence page list --target handbook
   sgw-agent confluence page search --target handbook --text "release process"
   sgw-agent confluence page show --target handbook --page 123
   sgw-agent confluence page comment --target handbook --page 778 --text "Checked: still accurate."
   ```

## コマンド

| コマンド | 権限 |
|---|---|
| `page show --page <id>` — ページをテキストで表示 | `read` |
| `page list [--under <id>] [--label <l>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [--limit <n>] [--cursor <c>]` | `read` |
| `page comment --page <id> --text <text>` — プレーンテキスト。1 行が 1 段落 | `comment` |

権限は対象ごとに 1 つずつ与える（`allow`）。ページの作成と更新は後で足す。

## 対象

対象は 1 つのスペース。キー:

| キー | 意味 |
|---|---|
| `space` | スペースキー |
| `read.trees` | このページツリー（ページとその下すべて）だけ。既定はスペース全体 |
| `read.labels` | このどれかのラベルが付いたページだけ |
| `read.exclude.trees`, `read.exclude.labels` | これは除く。除外が優先し、読みにも書きにも効く |
| `write.trees`, `write.labels` | コメントを書いてよい場所。既定は `read.trees`、`read.labels` |
| `write.exclude.trees`, `write.exclude.labels` | 書かない（読むことはできる） |

- ページ id はページの URL にある数字。文字列で書く: `["123456"]`
- ページの場所は呼び出しの時点で確かめる。除外したツリーの下へ移されたページは除外される
- 除外したページは、id で指定すれば拒否し（存在しないページと同じ拒否）、一覧と検索からは除く。
  ほかのページ経由でも読めない。本文はストレージ形式でだけ読み、インクルードはそこでは相手のタイトルで、本文ではない。エクスポートと添付ファイルのコマンドはない
- 書き込みは読める場所に限る。サイドカーは書く直前にもう一度ページの場所を確かめる

## 呼び出す API

| | Cloud | Data Center |
|---|---|---|
| ページ | `GET /wiki/api/v2/pages/{id}[?body-format=storage]`、`GET /wiki/api/v2/pages/{id}/ancestors`、`GET /wiki/api/v2/pages/{id}/labels`、`GET /wiki/api/v2/spaces/{id}` | `GET /rest/api/content/{id}?expand=space,ancestors,metadata.labels,version,history[,body.storage]` |
| 一覧、検索 | `GET /wiki/rest/api/content/search?cql=…&expand=space,ancestors,metadata.labels,version` | `GET /rest/api/content/search?…`（同じ） |
| コメント | `POST /wiki/api/v2/footer-comments` | `POST /rest/api/content`（`type: comment`） |
| `sgw check` | `GET /wiki/rest/api/user/current` | `GET /rest/api/user/current` |

Data Center は `host` のルートにあるものとして呼ぶ（`https://<host>/rest/api/…`）。
コンテキストパス（`/confluence`）の下にあるインスタンスにはまだ対応していない。

祖先やラベルが一度に返らない（続きのページがある）ページは場所が決まらないので、除く。
