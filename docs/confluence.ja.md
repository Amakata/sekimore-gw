# Confluence サイドカー

*[English](confluence.md)*

> **0.3.x では試験的な機能**（Issue #596）。`relay.sidecars.<name>` に `builtin: confluence` と書かない限り動かない。

ゲートウェイのイメージに組み込まれたコマンドサイドカー（[プロトコル](sidecar-protocol.md#built-in-sidecars)）。
AI はプロジェクトが指定したスペースで、Confluence のページを読み、コメントを書き、ページを作成・更新する。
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
         # path: /confluence               # コンテキストパスの下にある Data Center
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
               exclude: { trees: [123456, Archive/HR], labels: [secret] }
             write:
               trees: [777]
             body:
               allow: [info, note, code, mermaid]
               mermaid: { macro: mermaid-cloud }   # インスタンスで Mermaid を描くマクロ
             allow: [read, comment, create, update]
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
       depends_on: [sekimore-gw]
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
   sgw-agent confluence page create --target handbook --parent 777 --title "Notes" --body "<p>Hello</p>"
   sgw-agent confluence page show --target handbook --page 778 --storage     # ストレージ形式と版
   sgw-agent confluence page update --target handbook --page 778 --version 3 --body "<p>New text</p>"
   ```

## コマンド

| コマンド | 権限 |
|---|---|
| `page show --page <id> [--offset <n>] [--max <n>] [--outline]` — ページをテキストで表示。一度に 30000 文字まで（`--max` で 200000 まで）。返事に全体の `size`、メッセージに次の部分の `--offset` を示す。`--outline` は見出し（`h1`〜`h6`、500 まで）とその開始位置だけ。一部分の返事は `complete: false` を持つ。部分どうしの `version` を比べる。`--storage` も同じく分ける（すべての部分をつないでから `--body` で送り返す） | `read` |
| `page list [--under <id>] [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` — 語、`"フレーズ"`、`語*` で探す。それ以外の検索構文は空白として扱い、対になっていない引用符は断る | `read` |
| `page children --under <id>` — 直下の子ページ。それぞれの子の数つき | `read` |
| `page tree [--under <id>] [--depth <n>]` — 字下げしたツリー。既定 3 階層（最大 6）。それより深い枝は `… (N children)` と畳む。`--under` なしはスペースの最上位から（対象にツリーがあればそこから）。`sgw-agent` はツリーを表示する。`--json` で項目（`id`、`title`、`depth`、`children`、`line`、`path`: ツリーの上からのタイトルを `/` でつないだもの。対象の `trees` にそのまま書ける）を JSON で出す。`--json` では次ページのカーソルと注記は `message` フィールドに入る | `read` |
| `page show --page <id> --storage` — 編集用のストレージ形式 | `read` |
| `page comment --page <id> --text <text>` — プレーンテキスト。1 行が 1 段落 | `comment` |
| `page create --title <t> --body <storage> [--parent <id>]` | `create` |
| `page update --page <id> --body <storage> [--title <t>] [--version <n>]` — `--version` を渡すと、その間に変わったページは拒否する | `update` |

権限は対象ごとに 1 つずつ与える（`allow`）。

## 最近の変更と人

`page list` と `page search` は次を取る。組み合わせてよい（#673）。

| オプション | 意味 | 足す CQL |
|---|---|---|
| `--since <when>` | その時刻以降に変わったもの（分単位） | `lastmodified >= now("-<分>m")` |
| `--sort updated` | 新しく変わった順 | `order by lastmodified desc` |
| `--author <who>` | その人が作った | `creator = …` |
| `--updated-by <who>` | その人の変更がある。作成または編集したことがあるもの（最後の変更に限らず、`--since` の期間にも限らない）。Jira の `updatedBy()` と同じ意味 | `contributor = …` |

- `<when>`: 日付（`2026-12-01`。`--tz` のゾーンの 0 時。`Asia/Tokyo`、`+09:00`。既定はサイドカーの `timezone`、なければ UTC。UTC 以外ならメッセージに `dates read in <zone>`）、ゾーン付きの日時（`2026-12-01T09:00+09:00`、`…Z`）、
  今からさかのぼる期間（`12h`、`3d`、`2w`）。それ以外は拒否する。Confluence の現在時刻からの分で
  送るので、アカウントのタイムゾーンは関係しない
- `<who>`: `me`（`currentUser()`）、または項目が示す `author.id` / `updated_by.id`（Cloud は
  `accountId`、Data Center はユーザー名）。CQL の文字列として引用して送る
- `--sort` なしは従来どおり、一覧はタイトル順、検索は関連度順
- 1 ページを 1 行で表示する: `id | space | updated <when> by <name> (<id>) | title`。`--json` で全フィールド（`updated`、`updated_by`・`author`（`{id, name}`）、`space`、`parent`、`labels`、`line`）を出す
- 対象の絞り込みは常にクエリに入る。これらはさらに絞るだけ
- `--cursor` で続きを読むときは同じオプションを付ける。読んでいる間に変わったページは順番が動くことがある

## 対象

対象は 1 つのスペース。キー:

| キー | 意味 |
|---|---|
| `space` | スペースキー |
| `read.trees` | このページツリー（ページとその下すべて）だけ。既定はスペース全体 |
| `read.labels` | このどれかのラベルが付いたページだけ |
| `read.exclude.trees`, `read.exclude.labels` | これは除く。除外が優先し、読みにも書きにも効く |
| `write.trees`, `write.labels` | コメント、新しいページ（親で判断）、更新を書いてよい場所。既定は `read.trees`、`read.labels` |
| `write.exclude.trees`, `write.exclude.labels` | 書かない（読むことはできる） |
| `write.own_pages_only` | `true` なら、認証情報のアカウントが作ったページだけを更新する |
| `body.allow` | 作成・更新するページに入れてよいもの（下記） |
| `body.mermaid.macro` | Mermaid を書くマクロ。アプリのもの（`mermaid-cloud` など）か、コードブロックにする `code` |

- ツリーはページ id かタイトルで書く:
  - 数値はページ id（ページの URL にある数字）: `123456`
  - 文字列はタイトル `Onboarding`、またはタイトルのパス `Guides/Onboarding`。前の部分が次の親で、最後がそのページ。引用符で囲んだ数字もタイトル: `"2026"`
  - `/` を含むタイトルは、タイトルとしてもパスとしても引く。両方がページを指し、別のページなら曖昧として解決しない。スペース内に同じタイトルが 2 つあるときも解決しない
  - `sgw-agent confluence page tree --json` は各ページの `path` を出す。そのまま写せる
- タイトルは、ゲートウェイの起動後に対象を最初に使うときと、`sgw check` のたびにページ id に解決する。`sgw check` はタイトル → id を表示し、解決しないものがあれば失敗する。規則は id で判断する。すべて解決したときはゲートウェイを再起動するまでその結果を使い、その間に名前の変わったページ・移されたページも id のまま効く。解決しないものがある間は、呼び出しのたびに解決し直す
- 認証情報のアカウントから見えないページは解決しない。閲覧制限のあるページをタイトルで除外すると、その対象は閉じる。そうしたページは id で書く
- 解決しないタイトルは:
  - `read.trees`・`write.trees` では、それを除いて絞る。ほかのツリーが無ければ何も読まない（書かない）
  - `read.exclude.trees` では、直すまでその対象は何も読まず、何も書かない。除外が黙って外れることはない
  - `write.exclude.trees` では、直すまでその対象には何も書かない
  - エージェントには対象が閉じていることだけを伝え、どのタイトルかは伝えない。監査ログ（`target_closed`、`target_unresolved`）と `sgw check` が示す
- YAML は `0123`（先頭が 0）を文字列として読む。ページ 123 ではなくタイトルになる
- ページの場所は呼び出しの時点で確かめる。除外したツリーの下へ移されたページは除外される
- 除外したページは、id で指定すれば拒否し（存在しないページと同じ拒否）、一覧と検索からは除く。
  ほかのページ経由でも読めない。本文はストレージ形式でだけ読み、インクルードはそこでは相手のタイトルで、本文ではない。エクスポートと添付ファイルのコマンドはない
- 書き込みは読める場所に限る。サイドカーは書く直前にもう一度ページの場所を確かめる。`--parent` の無い新しいページはスペースの最上位に置かれ、`write.trees` があれば拒否する

## ページの本文

`--body` はストレージ形式。サイドカーが解析し、`body.allow` に無いものが入っていれば本文ごと拒否する（取り除いて送ることはしない）。
送るのは解析した結果を書き戻したものなので、Confluence に届くのは確かめたものそのもの。

| `body.allow` に書くもの | 本文に入れてよいもの |
|---|---|
| マクロ名（`info`、`code`、`expand` など） | そのマクロ |
| `*` | インスタンス自身のマクロのうち、本文にあるものだけを表示するもの: `anchor`、`code`、`column`、`details`、`excerpt`、`expand`、`info`、`noformat`、`note`、`panel`、`section`、`status`、`tip`、`toc`、`toc-zone`、`warning`。それ以外（アプリのマクロも）は名前を書く |
| `mention` | `ri:user`（メンション）。Confluence が名指しした人にメールを送る |
| `mermaid` | Mermaid の図。AI は `<ac:structured-macro ac:name="mermaid">` の `ac:plain-text-body` に図のソースを書き、サイドカーが `body.mermaid.macro` のマクロにして送る |
| `include` | 同じスペースで、この対象が読めるページの `include` / `excerpt-include`。それ以外は拒否 |
| `image`, `attachment` | `ac:image`。添付はそのページ自身のものだけ（ほかのページのものは常に拒否） |
| `link-out` | ほかのスペースへのリンクと URL（`https://`、`http://`、`mailto:`） |

- いつでもよいもの: 段落、見出し、リスト、表、強調、コードなどの書式、同じスペースのページへのリンク、`#anchor` へのリンク、タスクリスト、レイアウト。エディタが付ける `local-id`、`ac:local-id`、`data-table-width`、`data-layout`、`data-highlight-colour`、配置・大きさ・色・強調の `style`（`rgb()` 以外の関数や `url()` は不可）、HTML 4 のすべての名前付き実体参照（`&eacute;` など）
- `*` では許さないもの（一部）: HTML やスクリプトのマクロ（`html`、`html-include`、`iframe`、`widget` など）、それらを含みうる `unmigrated-wiki-markup`、ほかのページやそのプロパティ・タスク・人・ラベルを表示するマクロ（`children`、`pagetree`、`content-by-label`、`detailssummary`、`tasks-report-macro`、`contributors`、`listlabels`、`index` など）、添付を表示するマクロ（`viewfile`、`attachments` など）、サーバーが取りに行くマクロ（`rss`、`jira`）。名前を書けば許す。そのマクロが表示するものは対象で絞れない
- 設定に関係なく拒否するもの: `<script>` などの一覧に無い要素、イベント属性（`onclick`）、二度書いた属性、`javascript:` のリンク、コメント、知らない実体参照、閉じていないタグ
- ラベルで絞った対象（`read.labels`、`write.labels`）ではページを作らない。新しいページにはラベルが無く、対象の外になるため

## 呼び出す API

| | Cloud | Data Center |
|---|---|---|
| ページ | `GET /wiki/api/v2/pages/{id}[?body-format=storage]`、`GET /wiki/api/v2/pages/{id}/ancestors`、`GET /wiki/api/v2/pages/{id}/labels`、`GET /wiki/api/v2/spaces/{id}` | `GET /rest/api/content/{id}?expand=space,ancestors,metadata.labels,version,history[,body.storage]` |
| 一覧、検索 | `GET /wiki/rest/api/content/search?cql=…&expand=space,ancestors,metadata.labels,version,history` | `GET /rest/api/content/search?…`（同じ） |
| 子、ツリー | 検索に `parent in (…)` を付けて 1 階層ずつ。スペースの最上位は `GET /wiki/api/v2/spaces/{id}/pages?depth=root` | `GET /rest/api/content/{id}/child/page?expand=…` を 1 ページずつ（CQL は使わない）。スペースの最上位は `GET /rest/api/space/{key}/content/page?depth=root` |
| コメント | `POST /wiki/api/v2/footer-comments` | `POST /rest/api/content`（`type: comment`） |
| 作成 | `GET /wiki/api/v2/spaces?keys=…`、`POST /wiki/api/v2/pages` | `POST /rest/api/content`（`type: page`） |
| 更新 | `PUT /wiki/api/v2/pages/{id}`（親とスペースは送らない） | `PUT /rest/api/content/{id}`（同じ） |
| インクルード先のページ | `GET /wiki/api/v2/pages?space-id=…&title=…&status=current` | `GET /rest/api/content?type=page&spaceKey=…&title=…` |
| 自分のページ | `authorId` と現在のユーザーの `accountId` | `history.createdBy.userKey` と `userKey` |
| `sgw check` | `GET /wiki/rest/api/user/current` | `GET /rest/api/user/current` |
| タイトルで書いたツリー | `GET /wiki/api/v2/pages?space-id=…&title=…`、パスはページを id でも読む | `GET /rest/api/content?spaceKey=…&title=…`、パスはページを id でも読む |

Data Center は `host` のルートにあるものとして呼ぶ（`https://<host>/rest/api/…`）。`path` を
書くとその下を呼ぶ（`path: /confluence` なら `https://<host>/confluence/rest/api/…`。`sgw check` も）。
`path` は `host` のどこを呼ぶかを絞るだけで、サイドカーが届くのは引き続き `host` だけ。Cloud には
`path` を書けない。

祖先とラベルは、対象がそれを見るときだけ要る。ツリー（`trees`、`exclude.trees`）には祖先、
ラベル（`labels`、`exclude.labels`）にはラベルが要る。対象に要るものが検索結果にない（返らない、
または続きのページがある）ときは、`page show` と同じく ID でページを読む。それでも揃わないページは
除く。`space` だけの対象には、どちらも要らない。

結果が 1 ページ分すべて除かれたときは、その件数と続きの `--cursor` を返す。

`page children` と `page tree` は対象の中のページだけを表示し、数える。対象の外のページの下はたどらない
（親にないラベルで対象に入るページは `page list` で見る）。1 回の呼び出しで読むのは Cloud で 50 回、Data Center で 150 回まで。Data Center は子を 1 ページずつ読むので、広いツリーは早く止まる。
それより大きいツリーは止まった所に `… (not read)` を出し、`--under` で見る枝を示す。
