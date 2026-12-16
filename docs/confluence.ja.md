# Confluence サイドカー

*[English](confluence.md)*

> **0.3.x では試験的な機能**（Issue #596）。`relay.sidecars.<name>` に `plugin: confluence` と書かない限り動かない。古い書き方の `builtin: confluence` と、`docker-compose.relay.yml` や `compose.local.yml` に手で書いた Confluence のサービスは、0.3.x では動くが**非推奨で 0.4.0 で廃止**（`sgw plugin install confluence` を使う）。`sgw check` と `sgw verify` が警告し、代わりに書くものを示す。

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
         plugin: confluence                       # socket and resources: the plugin's own (#743)
         # optional: true                     # 0.3.4+: 使う人が一部だけのとき (docs/sidecar-protocol.md)
         host: example.atlassian.net
         deployment: cloud                 # または datacenter
         # attachment_max: 20971520        # 返す添付ファイルの上限（バイト、既定 20 MiB）
         # path: /confluence               # コンテキストパスの下にある Data Center
         # rate: { per_second: 10, burst: 20 }  # Confluence を呼ぶ速さ（既定値。429 は docs/sidecar-protocol.md）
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
             allow: [read, attachment, comment, create, update]
   ```

2. ホストで認証情報を入れる。

   ```sh
   sgw var set confluence/email --secret
   sgw var set confluence/api_token --secret     # Data Center: sgw var set confluence/token --secret
   ```

3. プラグイン: サービスを sgw の `.devcontainer/docker-compose.plugins.yml` に、ゲートウェイのイメージと版で入れる:

   ```sh
   sgw plugin install confluence
   ```

   入れたもの、まだ動いていないこと、残りの手順を表示する（手順 1 が済んでいれば `config.yml` の行は出ない）。最後の手順の `sgw plugin list` が、動いているかと dev が取り込んだかを示す。サービスを `docker-compose.relay.yml`（sgw のもの。`sgw update` が書き直す）や `compose.local.yml` に手で書かない。`sgw plugin` より前に手で書いたものは、`sgw plugin list` が実行するコマンドと変える `socket:` を示す。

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
   sgw-agent confluence page show --target handbook --page 778 --format raw  # ストレージ形式と版
   sgw-agent confluence page update --target handbook --page 778 --version 3 --body "<p>New text</p>"
   sgw-agent confluence page attachments --target handbook --page 123
   sgw-agent confluence attachment get --target handbook --page 123 --name "Login flow"     # draw.io の図を XML で
   sgw-agent confluence attachment get --target handbook --page 123 --name shot.png --out shot.png
   ```

## コマンド

| コマンド | 権限 |
|---|---|
| `page show --page <id> [--format markdown\|text\|raw] [--offset <n>] [--max <n>] [--outline]` — ページを Markdown（既定）、プレーンテキスト、ストレージ形式そのもの（raw）で表示（[形式](#形式)）。位置は表示した形式の文字数で数える。一度に 30000 文字まで（`--max` で 200000 まで）。返事に全体の `size`、メッセージに次の部分の `--offset` を示す。`--outline` は見出し（`h1`〜`h6`）とその開始位置だけ。一度に 500 個。`--outline --offset <n>` で位置 n からの見出しを出し、メッセージに次の見出しの開始位置を示す。一部分の返事は `part: true` を持つ（それだけで送り返す本文にはならない）。`complete` は続きがある間は `false`、ページ全体と最後の部分では `true`。部分どうしの `version` を比べる。`raw` も同じく分ける（すべての部分をつないでから `--body` で送り返す）。`--json` なしでは本文の前に 1 行、`<id>  <タイトル>  (v<版>, <size> characters, complete)`、一部分なら `(v<版>, part: characters <開始> to <終わり> of <size>)`、最後の部分には `complete` を付ける（#745）。`--json` ならすべての項目（`parent`、`labels`、`space`、`attachments` など） | `read` |
| `page list [--under <id>] [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` | `read` |
| `page search --text <words> [--label <l>] [<recent>] [--limit <n>] [--cursor <c>]` — 語、`"フレーズ"`、`語*` で探す。それ以外の検索構文は空白として扱い、対になっていない引用符は断る。日本語・中国語・韓国語の語の直後の `*` は何にも一致しない（Confluence の検索はその文字列を 1 文字ずつに分ける）。全角の `＊` はワイルドカードではない。語そのものかフレーズで探す。結果が空ならそう伝える | `read` |
| `page children [--under <id>] [--cursor <c>]` — 直下の子ページ（`--under` なしならスペースの最上位のページ。対象が trees を指定していないとき）。それぞれの子の数つきで 1 行ずつ（`id タイトル (N children)`）。1 回の呼び出しで読めるだけ出し、残りはメッセージの `--cursor` で続ける | `read` |
| `page tree [--under <id>] [--depth <n>]` — 字下げしたツリー。既定 3 階層（最大 6）。それより深い枝は `… (N children)` と畳む。`--under` なしはスペースの最上位から（対象にツリーがあればそこから）。`sgw-agent` はツリーを表示する。`--json` で項目（`id`、`title`、`depth`、`children`、`line`、`path`: ツリーの上からのタイトルを `/` でつないだもの。対象の `trees` にそのまま書ける）を JSON で出す。`--json` では次ページのカーソルと注記は `message` フィールドに入る | `read` |
| `page show --page <id> --format raw` — 編集用のストレージ形式（`--storage` も同じ） | `read` |
| `page attachments --page <id> [--limit <n>] [--cursor <c>]` — ページの添付ファイルを 1 行ずつ: `id \| メディアタイプ \| 大きさ \| updated <日時> by <人> \| ファイル名`。一度に 50（最大 100） | `read` |
| `attachment get --page <id> (--name <file> \| --id <id>) [--out <path>] [--force]` — そのページの添付ファイル 1 つ。テキストは表示し、それ以外は `--out` が要る（[添付ファイル](#添付ファイル)） | `attachment` |
| `page comment --page <id> --text <text>` — プレーンテキスト。1 行が 1 段落 | `comment` |
| `page create --title <t> --body <storage> [--parent <id>]` | `create` |
| `page update --page <id> --body <storage> [--title <t>] [--version <n>]` — `--version` を渡すと、その間に変わったページは拒否する | `update` |

すべての対象から一度に権限を外すときは、プロジェクト全体の deny に `confluence:<権限>` と書く（`relay.project.permissions` の `deny: [confluence:comment]`）。プラグインのインスタンスは自分の名前で書き（`confluence-legacy:comment`）、そのインスタンスの対象にだけ効く。`whoami` には出ず、呼び出しはその deny を示して拒否する（403）（#849）。

権限は対象ごとに 1 つずつ与える（`allow`）。対象の変更（`allow`、`deny`、その設定）とほかのリレーの設定は、ゲートウェイが起動するときに読む。`sgw restart`（または `sgw recreate`）を実行する。`sgw restart --sidecars` では反映されない。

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
- `--next` は `--cursor` と同じ（#844。Jira の一覧の続け方にそろえた）。メッセージは `--cursor` のまま。`--id` はページを指すところで `--page` と同じ（`page show`、`page attachments`、`page comment`、`page update`。`attachment get` の `--id` は添付ファイルの id なので別）。`page children` では `--under` と同じ。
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

- ツリーはページ id かタイトルのパスで書く:
  - 数値はページ id（ページの URL にある数字）: `123456`
  - 文字列はタイトルのパス: `Onboarding`、`Guides/Onboarding`。最初の部分はスペース内のページ、次の部分はその前のページの子。引用符で囲んだ数字もタイトル: `"2026"`
  - `/` は常に区切り。`/` を含むタイトルは `\/`、`\` は `\\` と書く: YAML の二重引用符なら `"Plans/Q1\\/Q2"`（一重引用符なら `'Plans/Q1\/Q2'`）
  - タイトルは書いたとおりに（大文字・小文字も、空白も）一致させる。`/` の前後に空白を入れない。同じ場所に同じタイトルのページが 2 つあれば解決しない。スペースの 250 を超えるページが同じタイトルのときも解決しない（それぞれ読み直すため）。そのページは id で書く
  - `sgw-agent confluence page tree --json` は各ページの `path` をエスケープ済みで出す。そのまま写せる
- タイトルは、ゲートウェイの起動時（解決するまでその対象は閉じる）、その後は 10 分ごと（解決しないものがある間は 1 分ごと）の呼び出しのとき、それと `sgw check` のたびにページ id に解決する。`sgw check` はタイトル → id を表示し、解決しないものがあれば失敗する。規則は id で判断する
- 除外と書き込み先（`write.trees`、それが無ければ `read.trees`）が解決した id は、起動時と `sgw check` からゲートウェイの `/data`（`resolved-names.json`）に残す。この記録を読めない・書けないときは対象を閉じ、`sgw check` が理由を示す（ファイルを退避すると記録をやり直す）。後で別のページを指すようになったら（名前の変更、移動、別のページが同じタイトルになった）:
  - 除外は、前に指したページも新しいページも除く
  - 書き込み先のツリーには書かない（それを除いて絞る）
  - `config.yml` が別の書き方（id や別のタイトル）にするまで、`sgw check` は失敗してそれを示し、監査ログには `target_changed` が残る
- 認証情報のアカウントから見えないページは解決しない。閲覧制限のあるページをタイトルで除外すると、その対象は閉じる。そうしたページは id で書く
- 解決しないタイトルは:
  - `read.trees`・`write.trees` では、それを除いて絞る。ほかのツリーが無ければ何も読まない（書かない）
  - `read.exclude.trees` では、直すまでその対象は何も読まず、何も書かない。除外が黙って外れることはない
  - `write.exclude.trees` では、直すまでその対象には何も書かない
  - エージェントには対象が閉じていることだけを伝え、どのタイトルかは伝えない。監査ログ（`target_closed`、`target_unresolved`）と `sgw check` が示す
- YAML は `0123`（先頭が 0）を文字列として読む。ページ 123 ではなくタイトルになる
- ページの場所は呼び出しの時点で確かめる。除外したツリーの下へ移されたページは除外される
- 除外したページは、id で指定すれば拒否し（存在しないページと同じ拒否）、一覧と検索からは除く。
  ほかのページ経由でも読めない。本文はストレージ形式でだけ読み、インクルードはそこでは相手のタイトルで、本文ではない。その添付ファイルも、id でも名前でも、一覧にも取得にも出さない（拒否は同じ）。エクスポートのコマンドはない
- 書き込みは読める場所に限る。サイドカーは書く直前にもう一度ページの場所を確かめる。`--parent` の無い新しいページはスペースの最上位に置かれ、`write.trees` があれば拒否する

## 添付ファイル

#685。一覧は `read`、取得は `attachment` が要る。`attachment` は対象の `allow` に書かない限り無効。

- `attachment get` はそのページ自身の添付ファイルの中から探し（`--id`、または `--name` に完全一致、無ければ `--name` に `.drawio` を付けた名前）、ページと名前からダウンロードする。ほかのページの添付ファイル、存在しない添付ファイル、対象の外のページや存在しないページの添付ファイルは、どれも同じ答え（対象の拒否、403、同じ文言）になる。対象の外へ移されたページの `page show` も同じ（以前は 404）
- 上限は `relay.sidecars.<name>.attachment_max` バイト（既定 20 MiB、最大 23 MiB）。超えるものは拒否する（413）。一覧が大きさを示していればダウンロードの前に断る
- テキスト（テキストのメディアタイプか拡張子で、UTF-8 として正しいもの）は `text`、それ以外は `content_base64` で返す。`sgw-agent` はテキストを、名前を示す 1 行（`<id>  <名前>  (<サイズ> bytes, <メディアタイプ>)`）に続けて、そのまま表示する。`--json` なら応答全体（#745）。それ以外は `~/sekimore-files` の下に保存する（名前を安全にしたもの、または `--out <path>` でそのディレクトリの中）。安全にした名前: `/` や `\` の後ろの最後の部分だけ。英数字、`.`、`-`、`_`、空白はそのまま、ほか（`[`、`]`、`:` など）は `_`。先頭の `.` と `-` は除き、200 文字まで（`shot [1].png` は `shot _1_.png` に保存する）。既存のファイルは `--force` なしでは上書きしない。書いた場所はフルパスで示す。ほかの場所（ワークスペースも）には書かない
- Confluence がダウンロードをリダイレクトしたときはたどらない。別のホストならそのホスト名を、Confluence 自身のページ（サインイン画面）なら認証情報の確認を促す
- draw.io のファイル（`application/vnd.jgraph.mxfile`、`.drawio`、中身が `<mxfile`）は、圧縮された図を展開した XML で返す（`drawio: expanded`）。図形、線、ラベルを読める。draw.io マクロは図の名前を拡張子なしで持つ: `page show` の `[drawio: Login flow]` は `attachment get --name "Login flow"`
- 中身はアップロードした人のもの。ページの本文と同じく信用しない

`page show`（Markdown とテキスト）の最後に添付ファイルを示す:

```text
Attachments: 4
- Login flow | application/vnd.jgraph.mxfile | 2210 bytes | referenced
- notes.md | text/markdown | 7 bytes
…
5 more: page attachments --target handbook --page 123
```

最初の 20 個まで。本文が使っているもの（画像、リンク、draw.io マクロ）には `referenced` を付ける。一覧を読めないときは 1 行でそう伝え、ページは表示する。部分ごとに表示するときは部分ごとに一覧を読み直すので、その間に添付ファイルが変わると `size` も変わる。部分どうしの `size` と `version` を比べる。項目の `attachments`（`count`、`more`、`shown`）にも同じものが入る。

Markdown ではリンク先も示す: リンクは `[text](page: <タイトル>, id <id>)`、`[text](attachment: <ファイル>)`、`[text](<アドレス>)`。画像は `![name](attachment: <ファイル>)` か `![image](<アドレス>)`。

**ページの名前は対象の中のものだけ示す**（#714）。本文が指すページ（`ri:page`、このサイトのアドレス `…/pages/<id>/…`・`pageId=<id>`・`/display/<space>/<title>`、マクロのパラメータ）は、本文の順にすべて調べる（#827）。対象の中のものはタイトルと id を示す。それ以外（対象の外、除外、別のスペース、ブログ投稿、存在しない、調べられなかった）はリンクの文字と `(page outside the target)` だけで、タイトル・id・アドレスは出さない。そのページのファイルは `(a file of a page outside the target)`。調べるのは 30 秒または 200 ページまで、または Confluence が速度を落とすよう求める（429）まで。そこで調べなかったページは `(page not looked up)` とし、これも何も出さない。すべてのリンクを書かれたとおりに見るには `--format raw`。テキスト形式も同じ。`raw` はストレージ形式そのまま。

パラメータの許可リストで示すマクロ（Markdown とテキスト）: `jira`（`[jira: <key>]`、`[jira: jql=<query>]`）、`status`（`[status: <title> (<colour>)]`）、`children`・`subpage_list`（`[child pages: page children --target <t> --under <id>]`）、`pagetree`（`[page tree: page tree --target <t> [--under <id>]]`）、`recently-updated`（`[recently updated pages: page list --target <t> --sort updated]`）、`view-file`・`image`（`[view-file: <file>]`。ほかのページのものは対象の中のときだけ）、`drawio`（`[drawio: <diagram>]`）、Mermaid（ソースがあれば `mermaid` ブロック、無ければファイル名）。それ以外は `[name]` と、パラメータが指すページを上のとおり（`[include: page outside the target]`）。

Markdown ではページの文字をマークアップとして読まれないようにエスケープする: `<` は `&lt;`、行頭の `#` と `>`、リンクの文字と行き先の `[ ] ( )`（コードの中はしない）。制御文字、双方向の上書き、見えない記号は Markdown とテキストから除く（`raw` からは除かない。`--body` で送り返すため）。表は 64 列まで、リストの字下げは 10 段、引用の入れ子は 5 段まで。Markdown がストレージ形式の 4 倍（と 64 KiB）を超えるときは切り、そう書く。

ソースを添付ファイルに置く Mermaid アプリは、パラメータにそのファイルが出るので `attachment get` で取る。マクロの代わりにソースを読む設定（読み取り用の `body.mermaid`）はまだ無い。アプリがどこに置くかを実機で確かめてから。

## 形式

#714。`page show --format`:

| 形式 | |
|---|---|
| `markdown`（既定） | GitHub 形式の Markdown。見出し、入れ子と番号付きのリスト、タスクは `- [ ]` / `- [x]`、`**太字**`、`*斜体*`、`~~取り消し~~`、`` `コード` ``、リンクと画像は上のとおり、表は GFM の表（1 行目を見出しにし、結合したセルは表の下に注記）、`code` / `noformat` は言語つきのコードブロック、`info`、`note`、`tip`、`warning`、`panel`、`expand` は引用（種類とタイトルを先頭に）、ソースを持つ Mermaid マクロは `mermaid` のブロック、`[drawio: <name>]`、それ以外のマクロは `[name]` と中身 |
| `text` | プレーンテキスト。見出しは `#`、リストは `- `、表の 1 行は 1 行のまま（セルは `\|` で区切り、セルの中の段落は ` / ` でつなぐ。秘密の列を伏せられるように）、マクロは `[name]` |
| `raw` | ストレージ形式そのもの。返事の `storage` に入る。編集して送り返す用（`--storage` も同じ） |

どれもストレージ形式だけから作る。表示用（エクスポート）の形式は使わない。インクルードしたページ（除外したページも）を取り込んでしまうため。インクルードは相手のタイトルで、本文ではない。`--offset`、`--max`、`complete`、`--outline`（見出しとその開始位置）、`--json` はどの形式でも使える。位置は表示した形式の文字数で数える。Markdown とテキストは最後に添付ファイルを示す。raw は示さない。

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
| タイトルで書いたツリー | `GET /wiki/api/v2/pages?space-id=…&title=…`、一致したページを id で読み直す | `GET /rest/api/content?spaceKey=…&title=…`、一致したページを id で読み直す |
| 添付ファイル（#685） | `GET /wiki/api/v2/pages/{id}/attachments?limit=…[&cursor=…]` | `GET /rest/api/content/{id}/child/attachment?limit=…&expand=version,container[&start=…]` |
| 添付ファイルの中身 | `GET /wiki/download/attachments/{page}/{name}`（リダイレクトはたどらない） | `GET /download/attachments/{page}/{name}` |

Data Center は `host` のルートにあるものとして呼ぶ（`https://<host>/rest/api/…`）。`path` を
書くとその下を呼ぶ（`path: /confluence` なら `https://<host>/confluence/rest/api/…`。`sgw check` も）。
`path` は `host` のどこを呼ぶかを絞るだけで、サイドカーが届くのは引き続き `host` だけ。Cloud には
`path` を書けない。

プロキシの HTTP Basic 認証の奥にあるサイトには届かない。`credentials.basic_username` /
`basic_password`（0.3.6+、[docs/redmine.ja.md](redmine.ja.md#http-basic-認証の奥にあるサイト)）は
Confluence では断る。Confluence 自身の資格情報が `Authorization` を使う（Data Center は Bearer
トークン、Cloud はメールと API トークンの Basic）。プロキシの Basic 認証が読むのもこのヘッダだけ。
プロキシの 401（`WWW-Authenticate: Basic` で、Atlassian の `X-AREQUESTID`、`X-AUSERNAME`、`X-ASEN`、`X-Seraph-LoginReason` のどれも無いもの）は、
トークンが断られたとは言わずプロキシのものと伝える。

祖先とラベルは、対象がそれを見るときだけ要る。ツリー（`trees`、`exclude.trees`）には祖先、
ラベル（`labels`、`exclude.labels`）にはラベルが要る。対象に要るものが検索結果にない（返らない、
または続きのページがある）ときは、`page show` と同じく ID でページを読む。それでも揃わないページは
除く。`space` だけの対象には、どちらも要らない。

結果が 1 ページ分すべて除かれたときは、その件数と続きの `--cursor` を返す。

`page children` と `page tree` は対象の中のページだけを表示し、数える。対象の外のページの下はたどらない
（親にないラベルで対象に入るページは `page list` で見る）。1 回の呼び出しで読むのは Cloud で 50 回、Data Center で 150 回まで。Data Center は子を 1 ページずつ読むので、広いツリーは早く止まる。
それより大きいツリーは止まった所に `… (not read)` を出し、`--under` で見る枝を示す。`page children` は途中で切らない（#827）。読めるだけ出して残りの `--cursor` を示すので、子がいくつあっても数回の呼び出しですべて出せる。`--under` なしではスペースの最上位のページを同じように出す。
