# Jira サイドカー

組み込みのコマンドサイドカー（#651）。エージェントは `config.yml` が名指しする Jira プロジェクトの課題を、関所を通して読み書きする。Jira Cloud と Jira Data Center に対応。**0.3.x では試験的な機能。** `relay.sidecars.<name>` に `plugin: jira` を書かない限り動かない。古い書き方の `builtin: jira` も 0.3.x では読むが、**非推奨で 0.4.0 で廃止**。`docker-compose.relay.yml` や `compose.local.yml` に手で書いた Jira のサービスも同じ（`sgw plugin install jira` を使う）。`sgw check` と `sgw verify` はどちらも警告し、代わりに書くものを示す。

プロトコルと関所が確かめること: [sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars)（英語）

## 試す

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
         # optional: true                     # 0.3.4+: 使う人が一部だけのとき (docs/sidecar-protocol.md)
         host: example.atlassian.net
         deployment: cloud                    # または datacenter
         # path: /jira                        # コンテキストパスの下にある Data Center
         # rate: { per_second: 10, burst: 20 }  # Jira を呼ぶ速さ（既定値。429 は docs/sidecar-protocol.md）
         credentials:                         # cloud
           email: "{jira/email}"
           api_token: "{jira/api_token}"
         # credentials:                       # datacenter: 個人用アクセストークン
         #   token: "{jira/token}"
     project:
       permissions:
         jira:
           ops:                               # エージェントが使う名前
             project: OPS                     # Jira のプロジェクトキー
             read_exclude_labels: [secret]
             transitions: [Start Progress, Done]
             fields: [summary, labels, priority]
             create_types: [Task, Bug]
             allow: [read, comment, transition, update, create]
   ```

2. 資格情報をホストで設定する:

   ```sh
   sgw var set jira/email --secret
   sgw var set jira/api_token --secret    # datacenter: sgw var set jira/token --secret
   ```

3. プラグイン: サービスを sgw の `.devcontainer/docker-compose.plugins.yml` に、ゲートウェイのイメージと版で入れる:

   ```sh
   sgw plugin install jira
   ```

   入れたもの、まだ動いていないこと、残りの手順を表示する（手順 1 が済んでいれば `config.yml` の行は出ない）。最後の手順の `sgw plugin list` が、動いているかと dev が取り込んだかを示す。サービスを `docker-compose.relay.yml`（sgw のもの。`sgw update` が書き直す）や `compose.local.yml` に手で書かない。`sgw plugin` より前に手で書いたものは、`sgw plugin list` が実行するコマンドと変える `socket:` を示す。

4. 作り直して確かめる:

   ```sh
   sgw recreate
   sgw check        # サイドカー jira: ok — example.atlassian.net (cloud): signed in as …
   ```

5. dev で:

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

### Jira サイトが 2 つあるとき

Jira サイトごとに、名前を付けたプラグインのインスタンスを 1 つ置く（#743）。ホスト、デプロイ、資格情報、ターゲット、権限はインスタンスごと。エージェントはインスタンス名で呼ぶ（`sgw-agent jira-legacy issue list --target old-ops`）。片方への許可はもう片方に届かない。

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

ホストは 1 つ目と同じく `domain_handlers`（`handler: https-relay`）と `allow_domains` に書く。`plugin:` のインスタンスは自分の名前のリソース（`jira-legacy`）を持つので、2 つがぶつからない。

## 権限

ターゲットごとに 1 つずつ与える。どれも他を含まない。

| 名前 | コマンド |
|---|---|
| `read` | `meta`、`issue show`、`issue list`、`issue search`、`issue attachments` |
| `comment` | `issue comment` |
| `transition` | `issue transitions`、`issue transition` |
| `update` | `issue update` |
| `create` | `issue create` |
| `attachment` | `attachment get`（#685） |

すべての対象から一度に権限を外すときは、プロジェクト全体の deny に `jira:<権限>` と書く（`relay.project.permissions` の `deny: [jira:comment]`）。プラグインのインスタンスは自分の名前で書き（`jira-legacy:comment`）、そのインスタンスの対象にだけ効く。`whoami` には出ず、呼び出しはその deny を示して拒否する（403）（#849）。

対象の変更（`allow`、`deny`、その設定）とほかのリレーの設定は、ゲートウェイが起動するときに読む。`sgw restart`（または `sgw recreate`）を実行する。`sgw restart --sidecars` では反映されない。

## 絞り込みに使える値（`meta`）

`sgw-agent jira meta --target <t> [--kind type|status|priority|version|component]`（#716、`read`）は
値を 1 行に 1 つ出す。種類、id、アカウントの言語での表示名、翻訳前の名前（Jira が返し、表示名と
違うとき括弧で）。

```
type 10001 タスク (Task)
status 3 進行中 (In Progress)
priority 2 高
version 20002 2.0
component 30001 API
```

- 出すのはターゲットが読むものだけ。読みの絞り込みが除く種別と、その種別にしか無いステータスは
  出さない。優先度はサイト全体、バージョンとコンポーネントはプロジェクトのもの。
- 名前で絞り込むオプションはどれも、ここに出る id も受け付ける（`--type 10001`）。ターゲットの設定も
  種別を id で、トランジションをその行き先のステータスの id で書ける。翻訳されたインスタンスでも設定に翻訳後の名前は要らない。
- `--json` では `kind`、`id`（Redmine と同じく文字列）、`name`、`untranslated`。誤った `--kind` は Jira に問い合わせる前に拒否する。

## 課題の表示（`issue show`）

`issue show --format markdown|text|raw`（#714。既定は Markdown）:

- `markdown`: フィールドの一覧（`- status: …`）、続いて `## Description`、`## Sub-tasks`、`## Links`、
  `## Attachments`、`## Comments`（各コメントは `### 作成者 — 時刻`）。Cloud の ADF と Data Center の
  wiki 記法を変換する: 見出し、リスト、タスクリスト、強調、リンク、言語付きのコード、パネルと引用、
  表（結合セルは注記）、画像は `![名前](attachment: 名前)`（名前の無い Cloud の画像は
  `![image](attachment)`）。本文の見出しは `####` から始める。本文で `#`〜`###`（後ろが空白かタブ）、
  フェンス、文の下の `---` / `===` に読める行はエスケープするか離して、節を偽装できないようにする。
  リンク先と画像名は区切りになる文字をエンコードするか除く。Data Center の wiki 記法の HTML エンティティ（`&lt;`、`&amp;`、`&#39;`、`&#x3C;`）は、コードの外で変換の前に戻す（#745）。Cloud の ADF の文字はプレーンテキストなので、エンティティも書かれたまま出す。そのうえで、タグや自動リンクを始めうる `<` は `&lt;`（`a <- b` は書かれたまま）、エンティティに読める `&` は `\&` で出す。双方向・ゼロ幅・
  行区切りの文字は除く。表は 64 列まで、本文は Markdown で 200,000 文字までで、切ったときはそう書く
  （`--format raw` なら全体）。本文に書かれた課題キー、URL、メンションは書かれたまま出す（課題自身の本文のため）。
- `text`: これまでどおりのプレーンテキストに、下のフィールドを加えたもの。
- `raw`: Jira が保存している本文。Data Center は wiki 記法、Cloud は ADF の JSON。
- どの形式でも Jira の標準フィールドを出す: 解決状況とその日時、コンポーネント、修正バージョンと
  影響バージョン、期限、親、サブタスク、リンク（向きに合わせたリンク種別と相手の課題）。親・サブタスク・リンク先は、ターゲットの条件の下で 1 回の検索
  （`id in (…)`）で引き、ルールに照らす。ターゲット内のものはキー、ステータス、要約で示し、それ以外は
  数だけ（`2 links to issues outside the target`）。Jira がこの検索を拒んだら、すべて数える。
- `--json` ではフィールドとして: `resolution`、`resolved`、`components`、`fix_versions`、
  `affects_versions`、`due`、`parent`、`subtasks`、`links`、`outside_target`（数）、`attachments`、`format`。
- 添付（#685）は Confluence の `page show` と同じ形で出す: `Attachments: <数>`、最初の 20 件を 1 行ずつ
  （`名前 | メディアタイプ | 大きさ`、説明が画像として使っていれば `| referenced`）、続いて
  `<n> more: issue attachments --target <t> --key <KEY-1>`。Markdown では `## Attachments` の下。
  `--json` の `attachments` は `{count, more, shown: [{id, name, media_type, size, referenced}]}`。
  **#714 からの変更**: 以前は `名前 (大きさ bytes, 作成者, 作成日時)` を並べ、リストで返していた。
- コメントのページ送り（`--comments`、`--comments-offset`）はどの形式でも使える。`older:` / `newer:` の
  行は、既定でない形式なら `--format` を含む。部分取得とアウトラインは無い。

## カスタムフィールド（`read_fields`）

エージェントが読んでよいカスタムフィールドはターゲットが挙げる（#720）。`read_fields` が無ければ何も出さない。

```yaml
ops: { project: OPS, read_fields: [customfield_10106, Epic Link, Sprint, チーム], fields: [customfield_10106], allow: [read, update] }
```

- 各項目はフィールドの id か名前。名前は Jira のフィールド一覧（`GET …/field`、要る呼び出しごと）で
  引く: Jira が出す名前を大文字小文字を区別せず、次に Cloud の翻訳前の名前。カスタムフィールド
  （`customfield_<数字>`）だけ。Jira に無い名前、2 つのフィールドが持つ名前、1 つのフィールドを 2 度
  挙げたものは、そのターゲットの `show` と一覧を拒否し、`sgw check` がどれかを言う（名前が重なる
  ときはその id も）。
- `issue show`（どの形式でも）は標準フィールドのあとに `名前: 値` を出す。2 行以上のテキストと
  Cloud のリッチテキストは、説明のあとに独立したブロックにする（`## Field: 名前`、`text` では
  `field 名前:`）。説明と同じく描画し、`--json` も同じ。一覧の各課題は `[種別] 要約` の前に
  ` | 名前: 値` を足す。80 文字を超える値、`|` や制御文字を含む値は数だけ出す
  （`(103 characters; issue show has it)`、`(4 lines; …)`）。マスキングはサイドカーのあとに行単位で
  かかるので、切ったりつないだりした値では秘密を見落としうるため。`--json` では `custom_fields`:
  各 `id`、`name`、`value`、`text`、ターゲット外の課題を指していれば `outside_target`（数）。
  一覧では複数行の値を `null` にし、`text` に数を出す。
- 値はフィールドのスキーマで読みやすくする（記憶による。実機で確かめる）: 数・日付・テキストは
  Jira のまま（Cloud のリッチテキストはプレーンテキスト）、選択肢はその値（連動は `親 / 子`）、
  人は `名前 (id)`（Cloud は `accountId`、Data Center はユーザー名）、バージョン・グループ・
  プロジェクトは名前、配列は `, ` でつなぐ、スプリントは `名前 (状態)`（Cloud のオブジェクトと
  Data Center の `…Sprint@…[…,state=ACTIVE,name=…]` 文字列）、課題（エピックリンク、親リンク）は
  ターゲット内ならキー、それ以外は `an issue outside the target`。キーは呼び出しごとに 1 回の検索
  （`<ターゲット> AND issuekey in (…)`、ターゲットのプロジェクトのキーだけ、100 件まで）で引き、
  答えをルールに照らす。Jira がこの検索を拒んだらすべて数える。ほかのオブジェクトは `(not shown)`。
  値は信頼できないテキストで、ほかと同じくマスクする。
- `--field "<名前><演算子><値>"` は `issue list` と `issue search` を、ターゲットが読むフィールドで
  絞る（`show` が出す名前、翻訳前の名前、id）。演算子: 選択肢・人・スプリント・課題・配列は `=`
  `!=`、数と日付はさらに `>` `>=` `<` `<=`、テキストは `~` だけ。値なしは `is EMPTY`（`!=` は
  `is not EMPTY`）。`cf[<id>] <演算子> "<値>"` として値を引用して送り（数は数であることを確かめて
  引用しない）、ターゲットの条件のあとに AND でつなぐ。課題の値（`--field "Epic Link=OPS-12"`）は
  先に読んでターゲットに照らす。ターゲット外、除外、存在しない課題は同じく拒否し、検索しない。
  ほかの誤り（型が受けない演算子、ターゲットが読まないフィールド）も検索の前に拒否する。
- **挙動の変更:** `issue search --jql` が名指せるのはシステムフィールドと、ターゲットが読むカスタム
  フィールドだけ（#792）。隠したフィールドで検索できると、その値が分かってしまう。条件と
  `ORDER BY` のフィールドを 1 つずつ読み、ターゲットが読むもの（`cf[<id>]`、`customfield_<id>`、
  `show` が出す名前、翻訳前の名前、Jira が挙げる JQL の句の名前。引用の有無を問わない）は
  `cf[<id>]` として送る。それ以外のカスタムフィールドは、Jira にあってもなくても同じ文で検索の前に
  拒否する。`read_fields` の無いターゲットはカスタムフィールドをすべて拒否し（Sprint、Epic Link、
  Rank もカスタムフィールド）、Jira に聞く前に拒否する。システムフィールドは JQL の名前で通し
  （引用を外して送る）、ターゲットが読まないカスタムフィールドに同じ名前のものがあれば拒否する。
  そのため `--jql` のたびに Jira のフィールド一覧を読む。ほかに拒否するもの: `text`（隠した
  ものも含めすべてのテキストフィールドを探す。`summary`、`description`、`comment` を名指す）、
  `filter`（保存した検索）、アプリが足すフィールド（`issueFunction`、`approvals`）、エンティティの
  プロパティ（`issue.property[…]`）、Jira 自身のものでない関数（アプリの関数は文字列に検索を
  持てる）、バックスラッシュを含むフィールド名、8 KiB を超える検索と括弧が 32 段より深い検索、
  JQL として読めない検索（`AND`、`OR`、`NOT` と括弧でつないだ条件、各々 `<フィールド> <演算子>
  <値>`、`IN`、`IS`、`WAS`、`CHANGED`。`&&`、`||`、`!` も。語の間は ASCII の空白だけ）。Cloud の
  `--next` では、エージェントが選んだフィールド（`--jql`、`--field`。トークンに封じてある）を、いまのターゲットに照らしてもう一度確かめる。この確かめより前のトークンは拒否する。
- `issue search --jql` で、状態・優先度・課題タイプ・解決状況をアカウントの言語で Jira が出す名前で
  引用して書いたもの（`status = "<翻訳された名前>"`）は、その id で送る（#843）。`--status` などの
  絞り込みがすでにそうしているのと同じ。Data Center の JQL は翻訳前の名前か id しか合わない（翻訳された
  名前は「フィールド 'status' に存在しない値」になる）。対象は `=`、`!=`、`IN`、`NOT IN`、`WAS`、
  `WAS IN`、`CHANGED FROM` / `TO`。同じ名前のものが複数あるとき（2 つのワークフローの同名の状態）は
  すべての id で送る（`=` は `in (…)` に）。調べるのはターゲットが読む値だけなので、隠した課題タイプ
  にしかない状態は書いたまま送る。書いたまま送るもの: 翻訳前の名前、id、引用していない語、
  バックスラッシュを含む値、ほかの演算子とフィールド。id で送ったものは `more:` の前の 1 行で示す。
  値を読むのは検索が値を引用しているときだけ。翻訳前の名前が並んでいないもの（Data Center の状態・
  優先度・解決状況）は、アカウントの `locale` が英語でなければ翻訳された名前とみなす（記憶による。
  `WAS`、`CHANGED` での id とあわせて実機で確かめる）。Jira がその種類の値を出さないとき（`/resolution`
  の 403）は書いたまま送り、`/myself` が答えないときは英語でないとみなす。id で書いて 32 KiB を超える
  検索は拒否する。
- `issue update --set` と `issue create --set` は、カスタムフィールドを id のほか Jira が出す名前でも
  受ける（`--set "Story Points=5"`）。そのフィールドは `fields` に id で挙がっていること。`fields` が
  許さない名前は、Jira にそのフィールドがあってもなくても同じ文で拒否する。2 つのフィールドが持つ
  名前は、`fields` が許す id を添えて拒否する。`create --set` は `summary`、`description`、`labels` を
  受けない（専用のオプションがある）。
- **挙動の変更:** カスタムフィールドの値は、型が受ける形で送る（記憶による。実機で確かめる）。名前でも
  id でも、Cloud でも Data Center でも同じ。カスタムフィールドの `--set` では、Data Center でも Jira の
  フィールド一覧を読む。

  | 型 | `--set` | 送る値 |
  |---|---|---|
  | 数値 | `Story Points=5` | `5`（数でなければ拒否） |
  | テキスト、日付 | `Notes=5`、`Due Day=2026-12-31` | `"5"`、`"2026-12-31"`（Cloud の段落フィールドは ADF） |
  | 選択肢 | `チーム=Beta` | `{"value": "Beta"}` |
  | ユーザー | `Reviewer=rae` | Cloud `{"accountId": "rae"}`、Data Center `{"name": "rae"}` |
  | バージョン、グループ | `Release=1.0` | `{"name": "1.0"}` |
  | プロジェクト | `Home=OPS` | `{"key": "OPS"}` |
  | 複数選択、複数ユーザー | `Platforms=Linux`、`Platforms=["Linux", "Mac, Intel"]` | 上の形のリスト。1 つずつ（カンマは値の一部） |
  | Epic Link、Parent Link | `Epic Link=OPS-12` | `"OPS-12"`。`--field` と同じく先に読んでターゲットに照らす |
  | スプリント、ほかの型 | `Sprint=2` | JSON に読めれば JSON、それ以外は文字列（これまでどおり） |

  値なし（`Reviewer=`）は `null` を送る（消す）。テキストフィールドは除く。JSON のオブジェクトか
  リストに読める値（`チーム={"id": "10401"}`）はそのまま送る。課題フィールドはキーだけを受ける。テキストと日付は常に文字列で送る。**挙動の変更:** `fields` に
  `parent` があれば、同じくターゲットに照らす（キーか `{"key": …}`、送るのは `{"key": …}`）。
  Jira のフィールド一覧にない `customfield_…` は拒否する。
  連動選択（cascading select）は JSON で渡す（`{"value": "Parent", "child": {"value": "Child"}}`）。
- `fields` のカスタムフィールドは、`issue show` で汎用の形では出さなくなった（生の値がターゲット外の
  課題キーでありうるため）。見るには `read_fields` に挙げる。

## 添付（`issue attachments`、`attachment get`）

#685。Confluence のサイドカーと同じ添付の API を使う（[confluence.ja.md](confluence.ja.md)）。

- `issue attachments --target <t> --key <KEY-1> [--limit <n>] [--next <n>]`（`read`）: 1 行ずつ
  `id | メディアタイプ | 大きさ | updated <作成日時> by <名前> (<id>) | ファイル名`。既定で 50 件、1〜100。
  続きがあれば `more: --next <n>`。Jira は課題と一緒にすべての添付を返す（`attachment` フィールド）ので、
  ページ分けはサイドカーが行う。ページごとに読み直すため、間の変更で位置がずれうる。
- `attachment get --target <t> --key <KEY-1> (--name <ファイル> | --id <id>) [--out <path>] [--force]`
  （`attachment`）: テキストは名前を示す 1 行（id、名前、サイズ、メディアタイプ）に続けてそのまま表示する。
  `--json` なら応答全体（#745）。それ以外は `~/sekimore-files`（`SEKIMORE_FILES_DIR`）の下に、`--out` か、
  名前を安全にしたもの（[Confluence と同じ](confluence.ja.md#添付ファイル)。`[`、`]` などは `_`）で書き、フルパスを示す。draw.io は XML で、圧縮された図は展開する。`--name Flow` で
  `Flow.drawio` が見つかる。Jira は 1 つの課題に同じ名前の添付を 2 つ持てる。そのときは `--name` を
  拒否し、`--id` で選ぶ。
- 課題自身の添付だけ: 課題を読み、ターゲットの**読む**ルールに照らし（書き込みの絞り込みでは添付を
  止めない）、その一覧から添付を探す。ターゲット外・除外・存在しない課題、ほかの課題の添付、課題に
  無い名前や id は、すべて関所と同じ 1 つの答え（`… is refused: what it would act on is not in the
  target <t>; nothing was done`、403）で、何もダウンロードしない。
- ダウンロードのパスはサイドカーが id（Data Center ではファイル名も、1 つのパスセグメントとして
  パーセントエンコードして）から作る。Jira が返す `content` のリンクは使わない: Cloud は
  `GET /rest/api/3/attachment/content/{id}?redirect=false`、Data Center は
  `GET /secure/attachment/{id}/{name}`（`path` があればその下）。
- **リダイレクトはたどらない。** Cloud には中身そのものを求める（`redirect=false`。記憶による。実機で
  確かめる）。それでもリダイレクトされたら拒否する。別のホストへなら、そのホストだけを伝える。Jira
  自身のページ（サインインのページ。相対でも自分のホストでも）へなら、資格情報の問題として伝える。
- ドットだけのファイル名（`.`、`..`）は Data Center のパスに入れられない（エスケープしても URL は
  ステップと読む）。その添付は何も聞かずに拒否する。`--name` が 2 つとも見つける添付
  （`--name Flow` に `Flow.drawio` が 2 つ）は `--id` で選ぶ。
- 実機で確かめること: Data Center が名前のセグメントの `%2F` を受けるか、名前を確かめているか。
- 大きさ: `relay.sidecars.<name>.attachment_max`（既定 20 MiB）。一覧での大きさが上回るものは
  ダウンロードの前に、読んでみて上回ったものは読む途中で拒否する。
- 返るものは信頼できない。マスク（`redact:`）はテキストの中身にかかる: `text` として返るファイル
  （テキストの型で、UTF-8 として正しいもの）。**バイナリと UTF-8 でないテキストは、マスクせずそのまま
  書く**。その `content_base64` はマスクに通さない（通すとファイルが壊れる）。base64 で送るテキスト
  （エスケープすると大きくなるもの）は、関所がそれを戻すようになってから（#729）マスクされる。

## 最近の変更と人

`issue list` と `issue search` は次を取る。組み合わせてよい（#673）。

| オプション | 意味 | 足す JQL |
|---|---|---|
| `--since <when>` | その時刻以降に変わったもの（分単位） | `updated >= "-<分>m"` |
| `--sort updated` | 新しく変わった順、次にキー順 | `ORDER BY updated DESC, key DESC` |
| `--assignee <who>` | その人の担当。`none` は担当なし | `assignee = …` / `assignee is EMPTY` |
| `--author <who>` | その人が報告した | `reporter = …` |
| `--updated-by <who>` | その人の変更がある（`--since` があればその間に） | `issue in updatedBy(…[, "-<分>m"])` |

- `<when>`: 日付（`2026-12-01`。`--tz` の 0 時）、ゾーン付きの日時（`2026-12-01T09:00+09:00`、`…Z`）、
  または今からさかのぼる幅（`12h`、`3d`、`2w`）。それ以外は拒否する。今から何分前かで送るので、
  アカウントのタイムゾーンに左右されない。
- `<who>`: `me`、`none`（`--assignee` だけ）、または項目が示す `assignee_id` / `reporter_id`
  （Cloud は `accountId`、Data Center はユーザー名）。JQL の文字列として引用して送る。`me` は
  `currentUser()`。`--updated-by` では `/myself` で得たサイドカーのアカウント。
- `--updated-by` は Jira の `updatedBy()`。最後の変更に限らず、その人の変更があれば当たる。
  これの無い Jira はクエリを拒む。
- `--sort updated` と `--jql` の `ORDER BY` は同時に使えない。`--sort` が無ければ並びは
  エージェントの `ORDER BY`、無ければ `updated DESC, key DESC`。エージェントの `ORDER BY` には、
  `key`・`issuekey`・`id` で並べていなければ `, key DESC` を足す。並びの同じ課題がページ間で
  入れ替わらないようにするため（#678）。
- 最後に変えた人は Jira の検索では分からない。
- `--next` には同じオプションを付け直す。ページを送る間の変更で、課題がページをまたいで動くことはある。
- Cloud のトークンは封をしてエージェントに渡す（AES-256-GCM。鍵はサイドカーの資格情報から作り、
  ターゲットとオプションに結び付ける）。Jira のトークンにはクエリ、つまりターゲットの絞り込みが入りうるため。
  最初のページのクエリも封の中に持ち、次のページはそれで聞く。このターゲット・このオプションで
  サイドカーが出したものでないトークンは拒否する。Data Center は次の `startAt`
  （0〜2147483647。Jira 自身の上限）。
- Jira が拒んだクエリ（400）には決まった文で答える。Jira の文はターゲット外の課題があることを
  明かしうる。Jira の文は関所の監査ログ（`api_call` の `detail`）に残る。

## 絞り込み

`issue list` と `issue search` は次も取る（#676）。上のオプションとも、互いにも組み合わせてよい。
値は JQL の文字列として引用し、ターゲットの条件とエージェントの `--jql` のあとに AND で足す。
ターゲットの絞り込みはいつも効く。

| オプション | 意味 | 足す JQL |
|---|---|---|
| `--status open\|closed\|all\|<名前>` | `open` / `closed` は Jira のステータスカテゴリ。ほかはステータス名（#694: 一覧の表示どおり、または翻訳前） | `statusCategory != Done` / `statusCategory = Done` / `status in (<id>)` |
| `--type <名前>` | 課題の種別。プロジェクトの種別から引く（名前、翻訳前の名前、id。無ければ引用して送る、#710） | `issuetype in (<id>)` / `issuetype = "<名前>"` |
| `--priority <名前>` | 優先度。一覧の表示どおり、または id | `priority in (<id>)` |
| `--version <名前>` | プロジェクトの修正バージョン、または id | `fixVersion in (<id>)` |
| `--parent <KEY-1>` | その子課題（Cloud はエピックの課題も） | `parent = <id>` |
| `--due overdue\|before:<日付>` | `--tz` で今日より前が期限／その日より前が期限 | `duedate < "<日付>"` |
| `--label <名前>` | ラベル | `labels = "…"` |
| `--created-since <when>` | その時刻以降に作られた | `created >= "-<分>m"` |
| `--field "<名前><演算子><値>"` | ターゲットが読むカスタムフィールド（#720、[上](#カスタムフィールドread_fields)） | `cf[<id>] <演算子> "<値>"` |
| `--tz <ゾーン>` | 日付を読むタイムゾーン。`Asia/Tokyo`、`UTC`、`+09:00` | — |

- ゾーンは `--tz`、無ければ `relay.sidecars.<name>.timezone`、無ければ UTC。UTC 以外で日付を読んだ
  ときは、`more:` の行の前に `dates read in <ゾーン>` と出す。`--since` と `--created-since` は今から
  何分前か、`--due` は日付で送るので、Jira のアカウントのタイムゾーンに左右されない。
- `--parent` は先に読んでターゲットに照らす。ターゲット外、除外、存在しない、は同じ答えで拒否し、
  検索はしない。
- `--status`、`--type`、`--priority`、`--version` は検索の前に id で引く（#694）。プロジェクトの
  ステータス（`GET …/project/{key}/statuses`）、種別、優先度（`GET …/priority`）、プロジェクトの
  バージョン（`GET …/project/{key}/versions`）から、アカウントの言語での表示名か翻訳前の名前で、
  大文字小文字を区別せずに探す（表示名が先、無ければ翻訳前の名前、無ければ #716 で `meta` が出す id）。どの言語のインスタンスでも、
  一覧に出た名前をそのまま渡せる。探すのはターゲットが読むものだけで、読みの絞り込みが除く種別と、
  その種別にしか無いステータスは含めない。見つからない名前は、ある名前を挙げて拒否する。Jira の 400 は
  出さない。翻訳前の名前を Jira が返さないものがあるとき（Data Center のステータス、優先度、バージョン、
  Data Center の Jira Software の種別 Story や Epic、#710）は、
  見つからなければ名前を引用して送り（Jira は翻訳前の名前を受け付ける）、Jira の 400 を同じ拒否に
  する。クエリにほかの自由な値（`--jql`、`--label`、`--updated-by`、人の id）もあるときは、Jira の 400 は
  ほかの拒否と同じ文で伝え、その拒否を原因の候補の 1 つとして添える。数に読める値（`10002`、`+10002`、`10002.0`、`-5`）は id として引き
  （`+10002` と `10002.0` は 10002）、見つからなければ送らずに拒否する（除外した種別の id、その種別にしか無いステータス、他のプロジェクトのバージョン）。ターゲットが読まない種別は、
  表示名でも翻訳前の名前でも、Jira に無い名前と同じく拒否する。Jira にはあってもプロジェクトが
  使わない名前と、ターゲットが読まない種別のうち翻訳前の名前が無いものの英語名は、引用して送り、
  拒否されず 0 件になる。Cloud の優先度は `/priority/search` からページごとに読む（無ければ `/priority`）。ラベルはそのまま送り、Jira がクエリを
  拒んだら `--label` を確かめるよう伝える。
- スプリントは、ターゲットが読むスプリントフィールドの `--field` でだけ絞る（`--version` は修正バージョン）。
- 各課題は 1 行で出る: `OPS-12 In Progress | High | Ann (acc-1) | due 2026-12-10 | updated … | [Task] 要約`。
  担当が無ければ `unassigned`。項目には `key`、`summary`、`type`、`labels`、`status`、`priority`、
  `assignee`、`assignee_id`、`reporter`、`reporter_id`、`due`、`updated` もある（`--json`。このとき次ページのカーソルとゾーンの注記は `message` フィールドに入る）。
  課題の全体は `issue show`。

## ターゲットの設定

| キー | 意味 | 書かないとき |
|---|---|---|
| `project` | Jira のプロジェクトキー | 必須 |
| `read_types`、`read_labels` | この種別の課題／このラベルのどれかを持つ課題だけ読む | すべて |
| `read_exclude_types`、`read_exclude_labels` | これらは読まない | なし |
| `write_types`、`write_labels`、`write_exclude_types`、`write_exclude_labels` | 同じことを comment・transition・update・create に | すべて／なし |
| `transitions` | 許すトランジション。名前か、行き先のステータスの id（`meta --kind status`。トランジション自身の id はワークフローごとで、別のワークフローでは別の遷移を指す） | ワークフローが出すものすべて |
| `fields` | `update`（と `create --set`）が変えてよいフィールド（`summary`、`description`、`labels`、`priority`、`assignee`、`customfield_…`）。id で書く。`--set` はカスタムフィールドを Jira が出す名前でも指せる | `update` は拒否 |
| `read_fields` | エージェントが読み、絞り込みに使えるカスタムフィールド。id か名前（#720） | 出さない |
| `create_types` | `create` が作れる課題の種別。`create --type` はその名前、表示名、id のどれでもよい | `create` は拒否 |

除外は許可に勝つ。`project`、`status`、`issuetype` は update できない。

- **書き込みは読みの絞り込みにも従う**（#678、2026-12-02 決定）。読めない課題にはコメント・
  トランジション・更新をせず、トランジションの一覧も出さない。`create` は読める課題だけ作る。
  `read_labels` と `write_labels`（または両方の `…_types`）があるとき、書き込みには両方にある
  ラベル（種別）が要る。共通するものが無ければ設定の読み込みで拒否する。update で課題を
  ターゲットの外に出すこと（除外ラベルを付ける、絞り込みのラベルを外す）はできない。
- **種別は Jira の id で比べる。** 名前は呼び出しのたびにプロジェクトの種別から引く（名前、または
  Cloud の翻訳前の名前。大文字小文字は区別しない）か id（`read_exclude_types: [10002]`、#716）。プロジェクトに無い名前（綴り違い、改名、
  サイドカーのアカウントと違う言語）があると、それを使う呼び出しは何も除外せずに通るのではなく
  拒否される。どれかは `sgw check` が、プロジェクトにある種別をその id とともに（`タスク (10001)`）示す。クエリと `create` は id を使う。
  共通するものが要る 2 つのリスト（`read_types` と `write_types`）では書いたとおりに比べるので、
  同じ種別を片方は名前、片方は id で書くと設定の読み込みで拒否される。どちらも同じ書き方にする。
  ほかのリストの間（`read_types: [Task]` と `create_types: [10001]` など）では、`sgw check` が
  同じ種別を 2 通りに書いたとして拒否する。
- ラベルの名前は大文字小文字を区別せずに比べる。Jira と違う書き方でも絞り込みと除外は効く。
- `project` は Jira のキーと同じく大文字。

## ターゲットに閉じ込めるしくみ

- 検索: エージェントの JQL は `project = "OPS" AND <読みの絞り込み> AND (<エージェントの条件>) ORDER BY <その並び>` として送る。括弧の釣り合わない、または閉じていない文字列のある JQL は拒否する。ターゲットが読まないカスタムフィールドを名指す JQL も拒否する（#792、[上](#カスタムフィールドread_fields)）。返ってきた課題は関所がもう一度確かめる。
- 課題は呼び出しの時点でどこにあるかで確かめる。別のプロジェクトに移された課題は移った先に従う。書き込みの前に関所がサイドカーに課題の場所を聞き（`/locate`）、ターゲットの外なら拒否する。サイドカーは書く直前にもう一度読み、id で書く。ターゲット外の課題、Jira が見せない課題、存在しない課題には同じ答えを返す。コマンド自身のオプション（`--set`）の誤りは、ターゲット内の課題にだけ伝える。
- `issue show --comments <n>`（0〜100、既定 20）は最後のコメントを出す。`--comments-offset <m>` で、
  古い方から数えて `m` 番目（0 から）から `n` 件を出す。本文に `comments 81-100 of 250, oldest first`
  と出し、ほかにもあれば返答の最後に `older: --comments-offset …` / `newer: --comments-offset …` を出す（#701）。
  最後のコメントより後の `--comments-offset` は、件数と最後のオフセットを添えて拒否する（#710）。
  コメントの無い課題に `0` を渡したときは 0 件を出す。
- ラベル（`--label`、`create --label`、`update --set labels=`）は 1 語ずつ。空白のあるラベルは Jira に
  聞く前に拒否する（#700）。JQL に文字列として入れる値はすべて引用し、引用符とバックスラッシュを
  エスケープする。
- `issue show` は、ターゲット外の課題、Jira が見せない課題、存在しない課題を同じ答えで拒否する（`OPS-9 is not in the target ops`、#697）。`sgw-agent` はエラーで終わる。
- `issue show` はターゲットが挙げるフィールドを名前か値で出す。それの無いオブジェクトは `(not shown)`。ターゲット外の課題を名指しうるため。`fields` の `parent`、`subtasks`、`issuelinks` はこの形では出さず、上のとおりターゲットに照らして出す。`customfield_…` もこの形では出さない（#720: カスタムフィールドは `read_fields` で型に合わせて出す）。
- `sgw check` はサインインのあと各ターゲットを確かめる。プロジェクトがあってサイドカーのアカウントから見えること、挙げた種別（名前か id）がすべてプロジェクトにあること、`read_fields` の各項目が 1 つのカスタムフィールドであること（#720）、Jira のフィールド一覧が読めること（#792、`--jql` のため）。`transitions` は確かめない
  （Jira はトランジションを課題ごとに出し、ワークフローの API には管理者権限が要る）。
- Jira が返すものは信頼できないテキスト。エージェントのガイドにそう書いてある。
- 資格情報は秘密ストアにあり、呼び出しごとに送られ、dev には届かない。サイドカーは関所の 443 パススルーを通って `host` にだけ届く。`host` には資格情報なしで dev からも届く（[sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars)）。

## 既知の制限（0.3.x）

- **HTTP Basic 認証の奥にあるサイトには届かない。** `credentials.basic_username` / `basic_password`
  （0.3.6+、[docs/redmine.ja.md](redmine.ja.md#http-basic-認証の奥にあるサイト)）は Jira では断る。
  Jira 自身の資格情報が `Authorization` を使う（Data Center は Bearer トークン、Cloud はメールと
  API トークンの Basic）。プロキシの Basic 認証が読むのもこのヘッダだけ。プロキシの 401
  （`WWW-Authenticate: Basic` で、Atlassian の `X-AREQUESTID`、`X-AUSERNAME`、`X-ASEN`、`X-Seraph-LoginReason` のどれも無いもの）は、トークンが断られたとは
  言わずプロキシのものと伝える。プロキシが守っていないホストで届くようにするか、プロキシで
  `/rest/` を通してもらう。

- **クエリで課題の有無が分かる場合が残る。** 検索の 400 には決まった文で答えるが、ターゲット外の
  キーの条件（`issuekey = OTHER-5`）は、課題が無ければ 400、あれば空の結果になりうる。0.3.x では
  受け入れる。
- **書き込みでの両方の絞り込み。** `read_labels` と `write_labels`（または両方の `…_types`）がある
  ターゲットでは、書き込みに両方のリストにあるラベル（種別）が要る。「それぞれ 1 つずつ」より厳しく、
  緩くはならない。共通するものが無いリストは設定の読み込みで拒否する。
- **スプリントは `--field` でだけ。** `--version` は修正バージョン。スプリントはスプリントフィールドを
  読むターゲットで `--field "Sprint=<名前>"` で絞る。Jira が知らないスプリント名ではクエリが失敗する
  （Jira の 400。ほかの拒否されたクエリと同じ文で伝える）。
- **課題のフィールドはアプリで見分ける。** カスタムフィールドを課題としてターゲットに照らすのは、
  スキーマがエピックリンクか親リンクのときだけ（#720）。課題キーを文字列で持つほかのアプリの
  フィールドは文字列として出る。そういうフィールドは `read_fields` に挙げない。
- **Data Center の `--parent`** はサブタスクだけを拾い、エピックの課題は拾わない（それは Jira
  Software のエピックリンクでつながり、送っていない）。Cloud は両方。

## 使う Jira API

`path` を書くと（Data Center のみ。`path: /jira`）、下の呼び出しはすべてその下に行く
（`https://<host>/jira/rest/api/2/…`。`sgw check` も）。サイドカーが届くのは引き続き `host` だけ。

| | Cloud | Data Center |
|---|---|---|
| サインインの確認、`--updated-by me` | `GET /rest/api/3/myself`（`accountId`） | `GET /rest/api/2/myself`（`name`） |
| ターゲットのプロジェクトと種別（`sgw check`、種別を挙げたターゲットの呼び出し、`--type`） | `GET /rest/api/3/project/{key}`（`issueTypes`: `id`、`name`、`untranslatedName`） | `GET /rest/api/2/project/{key}` |
| `--status` | `GET /rest/api/3/project/{key}/statuses`（種別ごとの `statuses`: `id`、`name`、`untranslatedName`） | `/2` で同じ |
| `--priority` | `GET /rest/api/3/priority`（`id`、`name`） | `/2` で同じ |
| `--jql` で引用した解決状況（#843） | `GET /rest/api/3/resolution`（`id`、`name`） | `/2` で同じ |
| `--jql` の、翻訳前の名前が並んでいない名前（#843） | `GET /rest/api/3/myself`（`locale`） | `/2` で同じ |
| `--version` | `GET /rest/api/3/project/{key}/versions`（`id`、`name`） | `/2` で同じ |
| `meta --kind component` | `GET /rest/api/3/project/{key}/components`（`id`、`name`） | `/2` で同じ |
| リッチテキストのカスタムフィールド（`customfield_…` の `update`） | `GET /rest/api/3/field`（`schema.custom` が `…:textarea` なら ADF で送る） | 使わない |
| `read_fields`、カスタムフィールドの `--set`（名前でも id でも、#720） | `GET /rest/api/3/field`（`id`、`name`、`untranslatedName`、`schema`: `type`、`items`、`custom`） | `GET /rest/api/2/field` |
| カスタムフィールドが指す課題（#720） | `POST /rest/api/3/search/jql`（`<ターゲット> AND issuekey in (…)`） | `POST /rest/api/2/search` |
| 表示 | `GET /rest/api/3/issue/{key}?fields=…` | `GET /rest/api/2/issue/{key}?fields=…` |
| 表示: ターゲット内の関連課題（1 回の検索に 50 件、全ページ。20 リクエストまで。残りは「not looked up」とし、それを出す検索を示す。カスタムフィールドが指す課題にも別に 20 リクエストまで使うので、`issue show` の調べは合わせて 40 まで。それを超えたキーは「an issue not looked up」） | `POST /rest/api/3/search/jql`（`<ターゲット> AND id in (…)`） | `POST /rest/api/2/search` |
| コメント | `GET /rest/api/3/issue/{id}/comment?startAt&maxResults` | `/2` で同じ |
| 添付の一覧（#685） | 課題の `attachment` フィールド（`GET /rest/api/3/issue/{key}?fields=…,attachment`） | `/2` で同じ |
| 添付の中身（#685） | `GET /rest/api/3/attachment/content/{id}?redirect=false` | `GET /secure/attachment/{id}/{name}` |
| 検索・一覧 | `POST /rest/api/3/search/jql`（`jql`、`maxResults`、`fields`、`nextPageToken`） | `POST /rest/api/2/search`（`jql`、`startAt`、`maxResults`、`fields`） |
| コメント追加 | `POST /rest/api/3/issue/{id}/comment`（本文は ADF） | `POST /rest/api/2/issue/{id}/comment`（テキスト） |
| トランジション | `GET`・`POST /rest/api/3/issue/{id}/transitions` | `/2` で同じ |
| 更新 | `PUT /rest/api/3/issue/{id}`（`fields`） | `/2` で同じ |
| 作成 | `POST /rest/api/3/issue`（`fields.project.key`、`issuetype.id` など） | `/2` で同じ |
| 認証 | `Basic base64(email:api_token)` | `Bearer <個人用アクセストークン>` |
