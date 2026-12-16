# Redmine サイドカー

[English](redmine.md)

[組み込みのコマンドサイドカー](sidecar-protocol.md#built-in-sidecars)（#595）。エージェントは
`config.yml` が名指す Redmine プロジェクトの中でだけ、チケットと Wiki ページを読み書きし、
作業時間を読んで記録する。
**0.3.x では試験的。** `relay.sidecars.<name>` に `plugin: redmine` を書かない限り動かない。
古い書き方の `builtin: redmine` と、`docker-compose.relay.yml` や `compose.local.yml` に手で書いた
Redmine のサービスは、0.3.x では動くが**非推奨で 0.4.0 で廃止**（`sgw plugin install redmine` を
使う）。`sgw check` と `sgw verify` が警告し、代わりに書くものを示す。

## 試す

1. `config.yml`: サイドカー、ホスト、ターゲット。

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
         # optional: true                     # 0.3.4+: 使う人が一部だけのとき (docs/sidecar-protocol.md)
         host: redmine.example.com
         # path: /redmine                     # サブ URI の下で動かしているとき
         # timezone: Asia/Tokyo               # 日付を読むタイムゾーン（既定は UTC）
         # rate: { per_second: 10, burst: 20 }  # Redmine を呼ぶ速さ（既定値。429 は docs/sidecar-protocol.md）
         credentials:
           api_key: "{redmine/api_key}"
           # basic_username: "{redmine/basic_username}"  # 0.3.6+: HTTP Basic 認証の奥にあるサイト（後述）
           # basic_password: "{redmine/basic_password}"
     project:
       permissions:
         redmine:
           ops:                                  # エージェントが呼ぶ名前: --target ops
             project: ops                        # Redmine プロジェクトの識別子
             allow: [read, comment, status]
             transitions: { New: [In Progress], In Progress: [Resolved] }
           platform:
             project: platform
             subprojects: true
             exclude: [platform-secret]
             allow: [read]
   ```

2. API キー（Redmine の「個人設定 → API アクセスキー」）をホストで:

   ```sh
   sgw var set redmine/api_key --secret
   ```

3. プラグイン: サービスを sgw の `.devcontainer/docker-compose.plugins.yml` に、ゲートウェイのイメージと版で入れる:

   ```sh
   sgw plugin install redmine
   ```

   `config.yml` にまだ要るものを表示する（手順 1 が済んでいれば何もない）。サービスを `docker-compose.relay.yml`（sgw のもの。`sgw update` が書き直す）や `compose.local.yml` に手で書かない。`sgw plugin` より前に手で書いたものは、`sgw plugin list` が実行するコマンドと変える `socket:` を示す。

4. 作り直して、キーとホストを確かめる:

   ```sh
   sgw recreate
   sgw check        # sidecar redmine: ok — redmine.example.com: the API key signs in as <login>
   ```

5. dev で:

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

## HTTP Basic 認証の奥にあるサイト

0.3.6+（#902）。Redmine の前のリバースプロキシで HTTP Basic 認証をかけているサイトがある。
それが無い呼び出しは、すべてプロキシの 401 になる。プロキシのユーザー名とパスワードを、API キーと
同じくシークレットストアへの参照でインスタンスに渡す。2 つそろえて書くか、どちらも書かない。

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

`sgw login` は API キーと同じくこれも尋ねる（`optional: true` のサイドカーなら飛ばせる）。

- そのインスタンスの呼び出しすべてに `Authorization: Basic …` として、`X-Redmine-API-Key` と並べて
  送る。送り先はその `host` だけ。別のインスタンスや別のホストには送らず、リダイレクトにも送らない
  （リダイレクトは追わない）。Redmine は API キーを先に読むので、プロキシが `Authorization` を
  そのまま渡しても、サイドカーがサインインするアカウントは変わらない。
- インスタンスごとに別の値を持つ。2 つのサイトの `redmine` と `redmine-legacy` なら
  `{redmine/basic_…}` と `{redmine-legacy/basic_…}`。
- `WWW-Authenticate` が Basic を求め、Redmine 自身のもの（`realm="Redmine API"`）でない 401 は
  プロキシのもの。`sgw check` とエージェントはそう伝える（`… asks for HTTP Basic auth (401,
  WWW-Authenticate: Basic): a proxy in front of the service …`、値が違えば
  `… refused the HTTP Basic credentials …`）。API キーが断られたとは言わない。
- `WWW-Authenticate: Basic` の無い 401 は Redmine 自身のもの（API キーが断られた）として伝える。
- `:` を含むユーザー名は送れない（Basic 認証では運べない）。

## ターゲット

| キー | 意味 |
|---|---|
| `project` | 必須。Redmine プロジェクトの**識別子**（`ops`）。id や名前ではない |
| `subprojects` | `true`: そのプロジェクトと配下すべて。既定はそのプロジェクトだけ |
| `exclude` | 外す子プロジェクト（配下ごと）。`subprojects: true` が要る。除外が勝つ |
| `transitions` | `status` 用: `{元: [先, …]}`、ステータス名か id（#716）、`*` は任意の元。無ければ Redmine のワークフローどおり |
| `fields` | `update` 用: 変えてよい項目（下記）。無ければ何も変えられない |
| `allow` / `deny` | `read`、`comment`、`status`、`update`、`create`、`time_read`、`time_log`（#903）。どれも他を含まない |

すべての対象から一度に権限を外すときは、プロジェクト全体の deny に `redmine:<権限>` と書く（`relay.project.permissions` の `deny: [redmine:comment]`）。プラグインのインスタンスは自分の名前で書き（`redmine-legacy:comment`）、そのインスタンスの対象にだけ効く。`whoami` には出ず、呼び出しはその deny を示して拒否する（403）（#849）。

対象の変更（`allow`、`deny`、その設定）とほかのリレーの設定は、ゲートウェイが起動するときに読む。`sgw restart`（または `sgw recreate`）を実行する。`sgw restart --sidecars` では反映されない。

プロジェクトの位置（親の連なり）は呼び出しのたびに Redmine から読む。別の親の下へ移した
プロジェクトは、新しい親に従う。

`fields` に書けるのは `subject`、`description`、`tracker_id`、`priority_id`、`assigned_to_id`、
`category_id`、`fixed_version_id`、`start_date`、`due_date`、`done_ratio`、`estimated_hours`、
`is_private`、カスタムフィールドの `cf_<id>`。プロジェクト、ステータス、注記、親は書けない。

## コマンド

どれも1つのターゲットに働き（`--target <名前>`）、そのターゲットの `allow` で許される。

| コマンド | 権限 |
|---|---|
| `meta [--kind tracker\|status\|priority\|version\|category\|activity] [--project <id>]`（#716） | `read` |
| `issue list [--project <id>] [--status open\|closed\|all] [--mine] [--limit n] [--offset n]` — `--next n` は `--offset n` と同じ（#844。Jira の一覧の続け方にそろえた） | `read` |
| `issue search --query <text> [同じオプション]` | `read` |
| `issue show --id <n>`（注記つき） | `read` |
| `wiki list [--project <id>]` | `read` |
| `wiki show --page <title> [--project <id>] [--version n]` | `read` |
| `issue comment --id <n> --text <text> [--private]` | `comment` |
| `issue status --id <n> --status <name>` | `status` |
| `issue update --id <n> --set <field>=<value>...` | `update` |
| `issue create --subject <text> [--description …] [--tracker <id>] [--priority <id>] [--project <id>]` | `create` |
| `time list [<時間の絞り込み>] [--limit n] [--offset n]`（#903） | `time_read` |
| `time show --id <n>` | `time_read` |
| `time activities [--project <id>]`: `--activity` に使えるサイトの作業分類。プロジェクト独自のものは出さない（`meta --kind activity` は `read` のもの） | `time_read` |
| `time summary [<時間の絞り込み>] [--by <条件>] [--columns day\|week\|month\|year] [--csv]` | `time_read` |
| `time log [--issue <n>] [--project <id>] --hours <h> [--date <d>] [--activity <name>] [--comment <text>]` | `time_log` |
| `time update --id <n> [--hours <h>] [--date <d>] [--activity <name>] [--comment <text>]` | `time_log` |

`--project` はターゲット内のプロジェクト。無ければターゲット自身。

`--json` では返答は 1 つの JSON 文書で、次ページのカーソルと注記は `message` フィールドに入る。

### 絞り込みに使える値（`meta`）

`meta`（#716）は値を 1 行に 1 つ出す。種類、id、名前。トラッカーは一覧するプロジェクト（`--project`、
無ければターゲットのもの）で使えるもの（`--type` はサイト全体のどれでも取る）。バージョンとカテゴリは
そのプロジェクトのもの。バージョンは共有されたもののうちターゲットが見せるものも含め、`(shared)` を
付ける（どのプロジェクトのものかは出さない）。ターゲットが取るプロジェクトからの共有と、ツリーの外から
システム全体への共有は出す。除外したサブプロジェクトのものと、それ以外のツリーの外からの共有は出さない。
`--version` も同じバージョンだけを取る。完了のステータスには `(closed)` を付ける。

```
tracker 1 Bug
status 5 Closed (closed)
priority 2 Normal
version 31 2.0 (shared)
category 42 画面
```

`--json` では `kind`、`id`（Jira と同じく文字列）、`name`、`closed`、`shared`。誤った `--kind` は Redmine に問い合わせる前に拒否する。
`activity` は使用中の作業時間の作業分類（サイト全体のもの）を出す（#903）。

### 最近の変更と人

`issue list` と `issue search` は次も取る。組み合わせてよい（#673）。

| オプション | 意味 | Redmine のフィルタ |
|---|---|---|
| `--since <when>` | その時刻以降に変わったもの | `updated_on=>=<UTC の日時>` |
| `--sort updated` | 新しく変わった順、次に id の大きい順 | `sort=updated_on:desc,id:desc` |
| `--assignee <who>` | その人の担当。`none` は担当なし | `assigned_to_id=me\|<id>\|!*` |
| `--author <who>` | その人が作った | `author_id=me\|<id>` |
| `--updated-by <who>` | 拒否する。Redmine の API にこのフィルタが無い | — |

- `<when>`: 日付（`2026-12-01`。使うタイムゾーンの 0 時）、ゾーン付きの日時（`2026-12-01T09:00+09:00`、`…Z`）、
  または今からさかのぼる幅（`12h`、`3d`、`2w`）。それ以外は拒否する。
- `<who>`: `me`、`none`（`--assignee` だけ）、または Redmine のユーザー id（数字）。項目の
  `assignee_id` / `author_id` に出るもの。それ以外（`!*`、`5|6`、`>=1`）は拒否するので、
  フィルタの演算子として読まれる値は通らない。`--mine` と `--assignee` の同時指定は拒否する。
- `--sort` が無ければ新しいチケット順（`id:desc`）。ページを送る間に動かない（#675）。`--sort updated` では、送る間の変更でチケットが別のページに移ることがある。
- 最後に変えた人は Redmine の一覧では分からない。

### チケットの絞り込み

`issue list` と `issue search` は次も取る。上と組み合わせてよい（#676）。綴りは Jira と同じ。

| オプション | 意味 | Redmine のフィルタ |
|---|---|---|
| `--status <s>` | `open`（既定）、`closed`、`all`、またはステータスの名前か id | `status_id` |
| `--type <名前>` | トラッカー | `tracker_id` |
| `--priority <名前>` | 優先度 | `priority_id` |
| `--version <名前>` | 一覧するプロジェクトの対象バージョン | `fixed_version_id` |
| `--label <名前>` | 一覧するプロジェクトのカテゴリ | `category_id` |
| `--parent <n>` | チケット `n` の子。`n` はターゲットの中にあること | `parent_id` |
| `--due overdue` | 期日が今日より前 | `due_date=<=<昨日>` |
| `--due before:<日付>` | 期日がその日より前 | `due_date=<=<前日>` |
| `--created-since <when>` | その時刻以降に作られた（`--since` と同じ形） | `created_on=>=` |
| `--tz <zone>` | 日付を読むタイムゾーン | — |

- 名前は Redmine の一覧で引き、id にして送る。Redmine の書き方どおり、または別の大文字小文字でも
  1 つに決まるなら取る。`meta` が出す id も取る（#716）。無い名前や id は、ある名前を添えて拒否する
  （他のプロジェクトのバージョン、カテゴリは取らない）。トラッカーはサイト全体のもの（`meta` は
  プロジェクトで使えるものを出す）。`open`・`closed`・`all` は同名の
  ステータスより優先する。
- バージョンとカテゴリは一覧するプロジェクトのもの。`subprojects` のターゲットでサブプロジェクトの
  ものを使うときは `--project` を付ける。実機では未確認。
- `--parent` は先に親を読み、ターゲットの外なら拒否する（表示を拒むのと同じ）。
- 日付（日付だけの `--since` と `--created-since`、`--due`）は `--tz`、無ければ
  `relay.sidecars.<name>.timezone`、無ければ UTC で読む。タイムゾーンは IANA 名（`Asia/Tokyo`。
  tz データベースを同梱）、`UTC`、固定オフセット（`+09:00`）。それ以外は拒否する（`timezone` は
  読み込み時）。`overdue` はそのタイムゾーンの今日より前。UTC 以外で日付を読んだ返事は、
  `more: --offset <n>` の前に `dates read in <zone>` と書く。

### 一覧の各項目

短い形（#676）: `id`、`subject`、`type`、`status`、`priority`、`assignee` と `assignee_id`、
`author` と `author_id`、`due`、`updated`、それらを 1 行にした `line`。

```text
#200 In Progress | High | Ann (7) | due 2026-12-01 | updated 2026-12-01T00:00:00Z | [Feature] Fix the login
```

説明やノートを含むチケット全体は `issue show` で見る。

### 作業時間（#903）

権限は専用の `time_read`（`time list`、`time show`、`time summary`）と `time_log`（`time log`、
`time update`）。`read` や `update` に含まれず、それらも含まない。プロジェクト全体で
`deny: [redmine:time_log]` とすると、すべてのターゲットで記録できなくなる。

`<時間の絞り込み>`（`time list` と `time summary`）:

| オプション | 意味 | Redmine の絞り込み |
|---|---|---|
| `--project <id>` | ターゲット内のプロジェクト（既定はターゲット自身） | `project_id`、`subproject_id=!*\|*` |
| `--issue <n>` | そのチケットの作業時間。チケットはターゲット内であること | `issue_id` |
| `--user me\|<id>` | その人の作業時間 | `user_id` |
| `--from <d>`、`--to <d>` | その日以後、その日以前 | `from`、`to` |
| `--activity <名前か id>` | 作業分類（`meta --kind activity`） | `activity_id` |
| `--tz <zone>` | `today`、`yesterday` を読むタイムゾーン | — |

- 日付 `<d>` は `2026-12-01`、`today`、`yesterday`。`today` は `--tz`、無ければ
  `relay.sidecars.<name>.timezone`、無ければ UTC で読む。`--date` の無い `time log` はその今日に記録する。
  Redmine の日付（`spent_on`）は日であり、タイムゾーンでずらさない。
- 時間は `1.5` か `1:30`。0 より大きく 1000 未満。コメントは 1024 文字まで。
- Redmine の答えも絞り込みに照らし直す。絞り込みを無視する Redmine でも一覧は広がらない。

`time list` は 1 ページと、その作業時間のチケット、場所を確かめるプロジェクトを、summary と同じ
1 回の呼び出しの予算（100 リクエストか 20 秒）の中で読む。超えたらそう言って失敗する（502）。
1 行に 1 件、新しい日から。最後にそのページの合計:

```text
104 2026-12-02 1.00h | Bot (1) | Development | #14
101 2026-12-01 2.00h | Bot (1) | Design | no issue | plan
total 3.00 h in 2 entries on this page
more: --offset 2
```

`--json` では `id`、`date`、`hours`、`user`、`user_id`、`activity`、`activity_id`、`issue`、
`project`、`comment`、`line`。`time show` は Redmine の答えのまま見せる。

`time summary` は Redmine の作業時間のレポート（作業時間 → レポート）と同じものを作る:

- `--by` は `user`、`activity`、`issue`、`version`、`tracker`、`category`、`status`、`project` の
  1 つ以上。外側から順に（`--by user,activity`）。レポートの「追加」で重ねる条件と同じ。
  `version`、`tracker`、`category`、`status` はチケットのもの（対象バージョンと今のステータス）。
  チケットの無い作業時間は `[none]` で、最後に並ぶ。行は名前順。
- `issue`、`version`、`tracker`、`category`、`status` はチケットが何かを見せるもので、`read` のもの。
  ターゲットが実際に `read` を与えている（`allow` にあり、`deny` に無く、プロジェクト全体の
  `deny: [redmine:read]` も無い）ときだけ使え、そうでなければ Redmine に問う前に拒む（403）。
  `user`、`activity`、`project` は `time_read` だけで使える。ターゲットが与えている権限はゲートウェイが
  呼び出しごとに伝える（`grants`、[サイドカーのプロトコル](sidecar-protocol.md#what-crosses)）。
  伝えない呼び出し（古いゲートウェイ）は `read` が無いものとする。プラグインのインスタンスにも
  伝える（送るのはゲートウェイで、何がサイドカーを動かしていても同じ）。
- プロジェクト独自の作業分類は、レポートと同じく、その代わり元のサイトの作業分類の行に数える。
  Redmine のプロジェクトの一覧が `parent_id` を返せばそれで、返さなければ同じ名前のサイトの作業分類
  （1 つだけのとき）で決める。
- `--columns day|week|month|year`（既定は `month`。レポートと同じ）: `--from`（無ければ最初の
  作業日）から `--to`（無ければ最後）までの期間ごとに列を作る。空の期間も列にする。見出しは
  レポートと同じ（`2026-12-01`、ISO 週の `2026-49`、月の `2026-1`、`2026`）。レポートが止まる
  100 列を超えると拒む。日付を絞るか、広い列にする。
- `Total time` の列と `Total time` の行。時間は小数 2 桁。
- 出力は文字の表（その後に件数と時間の 1 行）、`--csv`（見出しと行だけ。後に何も付けない。作業時間が無ければ見出しだけで、`(no results)` は出さない）、
  `--json`（1 行が 1 項目。`kind` は `header`、`row`、`total`。行には `level`、上の行の値も含めた
  `criteria`、列ごとの `hours`、`total`）。`--json` のとき `--csv` が変えるのは各項目の `line` だけ。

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

レポートには JSON の API が無い（HTML のページと `report.csv` だけ）。そのため `/time_entries.json` を
最後まで読んで作る。全ページと、そこにある作業時間のチケットを、1 回の呼び出しで 100 リクエスト・
20 秒まで読む（プロジェクト、アカウント、作業分類、チケット、ページの、呼び出しのすべてのリクエストを数える）。
超えたらそう言って失敗し、途中までの表は出さない。絞り込みで狭める。`total_count` の無い答えも失敗にする（502）。
最後のページか短いページかが分からないため。ページは `sort=spent_on:desc,id:desc` の一つの順で問う。
これを断る Redmine（4xx か 5xx）には `sort=spent_on:desc` で 1 回だけ問い直し、以後のページもそうする。監査に残す。
読んでいる間に作業時間が変わった（Redmine の件数と読んだ件数が違う、同じ作業時間が 2 つのページに出た）ときも
失敗する（409）。もう一度実行する。

`time log` は `--issue` に、無ければプロジェクト（`--project`、無ければターゲット自身）に、
API キーでサインインする Redmine アカウントとして記録する。他の人としては記録しない。`user_id` は
送らず、`--user` は `me`（かそのアカウント自身の id）しか受け付けない。`time update` はそのアカウントの
作業時間しか変えない。他の人のものは、Redmine が許しても、何も書かずに拒む（403）。変えられるのは
時間、日付、作業分類、コメント。チケット、プロジェクト、ユーザーは変えない。書いたものは読み直し、
Redmine が受け付けなかったものはそう伝える。書いた後に別のユーザー、プロジェクト、チケットを指していたら、
そう伝え（409、人に知らせる）、監査に残す。

## ターゲットに留めるもの

- どのコマンドも、まず対象の場所（プロジェクト、またはチケットのプロジェクト）を求める。
  ターゲットの外なら、ゲートウェイが何もせずに拒む。
- 一覧は `subprojects: true` でない限り `subproject_id=!*` で Redmine に問う。返ってきた
  チケットもゲートウェイがターゲット外を落とす。総数は渡さない。続きのあるページは `more: --offset <n>` を返す。ゲートウェイが落とす前の Redmine の答えで判断するので、空のページでも続きがあることがある。`--query` に `|` は使えない（Redmine がそこで値を分ける）。
- 一覧で得た各チケットを、送ったフィルタに照らし直す（#905）: `--status`（ステータスの id。`open` と
  `closed` はチケットのステータスに `is_closed` があるときだけ）、`--type`、`--priority`、`--version`、
  `--label`、`--parent`、`--assignee` と `--author`（`me` は除く。Redmine の `me` はアカウントのグループも
  含む）、`--due`（Redmine は `<=` をアカウントのタイムゾーンで読むので翌日も取る）、`--since`、`--created-since`。1 件でも合わなければ、その Redmine はそのフィルタを
  無視している（古いものは `parent_id` を無視する）。絞らない答えを返さず、オプションを挙げて拒否する。
  代わりに使うもの（`--status all`、日付なら `--sort updated`）を添える。`--query` は照らせない。
  時刻は RFC 3339 と古い Redmine の `2026/12/01 10:00:00 +0900` を読む。それ以外の形は拒否する。
- 古い Redmine は `updated_on` / `created_on` の日時を拒否する（422。その項目名を挙げる。日付を挙げない 422 は Redmine の言葉のまま返す）。そのときは日付で問い直し
  （時刻の 12 時間前の UTC の日付。どのタイムゾーンでも時刻より遅く始まらない）、時刻より前のチケットを
  除き、`more:` の前の行でそう書く（このページのターゲット内で除いた数も）。どのタイムゾーンで読んでもその日より前の
  チケットが返れば、Redmine は日付を無視している。拒否する。ページ送りは Redmine の答えの
  まま。日付も拒否する Redmine では、その言葉と、代わりに使う `--sort updated` を添えて拒否する。
  ページごとにまず日時で問うので、そうした一覧は 1 ページにつき拒否される問い合わせが 1 回増える。
- 書き込みは、書く直前にチケットを読み直し、サイドカー自身もターゲットに照らす。
- 作業時間は、自分のプロジェクトと、チケットに付いたものはそのチケットのプロジェクトでも場所を確かめる。
  ターゲットの外のものは一覧からも、どの合計（summary も）からも除き、id で頼まれても拒み、書かない。
  `time update` は書く直前に作業時間を読み直す。
- `time summary --by issue|version|tracker|category|status` はチケットが何かを見せる。ゲートウェイが
  呼び出しで伝える、実際に `read` を与えているターゲットでだけ使える。
- `transitions` と `fields` はサイドカーが確かめる（ターゲットの設定はゲートウェイが送る）。
- Redmine が黙って捨てたステータスや項目は読み直して伝え、済んだとは言わない。どれも受け付けられなかった
  update はエラーにする。読み直しは Redmine の形で比べる（時間の `1:30` と `1.5`、`1` と `true`、
  複数値の項目の `a,b` は集合として。複数値の項目はリストで送る）。
- Redmine が受け付けた書き込みの読み直しに失敗したときは、済んだと伝える（繰り返させない）。
- ステータス変更は、確かめた変更前のステータスが実際の変更前と同じかを履歴（journal）で確かめる。
  その間に別の人が変えていたらエラー（409）。
- `transitions` のあるターゲットでは `tracker_id` の変更を拒む（何も書かない）。トラッカーが変わるとステータスが
  transitions の外に移ることがある。変えるときは Redmine で変えるか、`transitions` の無いターゲットを用意する。
- チケットは `parent` と、プロジェクト間の移動・親・関連の履歴を除いて見せる。ターゲット外の
  チケットやプロジェクトを指すことがあるため。
- リダイレクト（名前の変わった wiki ページ）は移動したと伝え、追わない。
- `sgw check` は各ターゲットの `project` と `exclude` を引き、キーで見えないもの、ターゲットの
  プロジェクトの下に無いものがあれば失敗する。綴りを誤った `exclude` は何も除外しないため。
  `transitions` に Redmine に無いステータス（名前か id）があっても失敗する（#716）。
- API キーは `X-Redmine-API-Key` で `host` にだけ送る。ログには出さない。監査に残るのは各呼び出しの
  メソッド、パス（クエリなし）、ステータス。
- Redmine から読んだものは信頼できない文字列。エージェントのガイドにそう書いてある。
- `host` はキー無しなら dev からも届く（[Built-in sidecars](sidecar-protocol.md#built-in-sidecars)）。
  インスタンスの匿名アクセスは切っておく。

## 頼っている Redmine API

Redmine 5.x 以降を想定（版は未確認）。実機で確かめること。`any_searchable` の無い Redmine は
これを無視し、`issue search` は普通の一覧を返す（ターゲットの中のまま）。リダイレクトは追わない
（3xx はエラー）。

`path` を書くと（`path: /redmine`）、下の呼び出しはすべてその下に行く
（`https://<host>/redmine/issues.json`。`sgw check` も）。サイドカーが届くのは引き続き `host` だけ。

| 呼び出し | 用途 |
|---|---|
| `GET /users/current.json` | `sgw check`（正しいキーが無ければ 401） |
| `GET /projects/<id または識別子>.json` → `project.id`、`identifier`、`parent.id` | プロジェクトの位置 |
| `GET /issues.json?project_id=&subproject_id=!*\|*&status_id=&assigned_to_id=&author_id=&updated_on=>=&tracker_id=&priority_id=&fixed_version_id=&category_id=&parent_id=&due_date=<=&created_on=>=&sort=&limit=&offset=` | `issue list` |
| `GET /issue_statuses.json`、`/trackers.json`、`/projects/<id>.json?include=trackers` → `project.trackers`（`meta`）、`/enumerations/issue_priorities.json`、`/projects/<id>/versions.json`（共有されたバージョンも。それぞれに `project`）、`/projects/<id>/issue_categories.json` | 絞り込みの名前を id に、`meta` |
| 同じく `any_searchable=~<text>` | `issue search` |
| `GET /issues/<id>.json?include=journals` → `issue.project.id` | `issue show`、場所の確認 |
| `GET /issues/<id>.json?include=allowed_statuses`、無ければ `GET /issue_statuses.json` | `issue status` |
| `PUT /issues/<id>.json` `{"issue": {"notes", "private_notes"}}` | `issue comment` |
| `PUT /issues/<id>.json` `{"issue": {"status_id"}}`、読み直し | `issue status` |
| `PUT /issues/<id>.json` `{"issue": {<項目>, "custom_fields": [{"id", "value"}]}}`、読み直し | `issue update` |
| `POST /issues.json` `{"issue": {"project_id", "subject", "description", "tracker_id", "priority_id"}}` | `issue create` |
| `GET /projects/<id>/wiki/index.json`、`GET /projects/<id>/wiki/<title>[/<version>].json` | `wiki list`、`wiki show` |
| `GET /time_entries.json?project_id=&subproject_id=!*\|*&user_id=&activity_id=&issue_id=&from=&to=&sort=spent_on:desc,id:desc&limit=&offset=` → `time_entries`、`total_count` | `time list`、`time summary`（#903） |
| `GET /projects/<id>.json?include=time_entry_activities` → `project.time_entry_activities[].parent_id` | `time summary --by activity`: プロジェクトの作業分類を、その代わり元のサイトの作業分類と一緒に |
| `GET /issues.json?issue_id=<id>,<id>…&status_id=*&limit=100`、答えに無いものは `GET /issues/<id>.json` を 1 件ずつ | 作業時間のチケット: その場所と、summary の条件 |
| `GET /time_entries/<id>.json` → `time_entry` | `time show`、`time update`、場所の確認 |
| `GET /enumerations/time_entry_activities.json` → `time_entry_activities` | `--activity`、`meta --kind activity`、`time activities` |
| `GET /users/current.json` → `user.id` | `time log`、`time update`、`--user me` |
| `POST /time_entries.json` `{"time_entry": {"issue_id" または "project_id", "spent_on", "hours", "activity_id", "comments"}}` | `time log` |
| `PUT /time_entries/<id>.json` `{"time_entry": {"hours", "spent_on", "activity_id", "comments"}}`、読み直し | `time update` |

作業時間の呼び出しは記憶にある Redmine の REST API の文書に基づき、実機ではまだ確かめていない。
`/time_entries.json` の絞り込み（`subproject_id`、`activity_id`、`issue_id`）と
`sort=spent_on:desc,id:desc`、`/issues.json` の複数 id の `issue_id`、プロジェクトの作業分類の
`parent_id`、レポートの期間の見出しが対象。Redmine の `report.csv`
（`/projects/<id>/time_entries/report.csv`）は使わない。
