# Jira サイドカー

組み込みのコマンドサイドカー（#651）。エージェントは `config.yml` が名指しする Jira プロジェクトの課題を、関所を通して読み書きする。Jira Cloud と Jira Data Center に対応。**0.3.x では試験的な機能。** `relay.sidecars.<name>` に `builtin: jira` を書かない限り動かない。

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
         builtin: jira
         socket: /run/sekimore-sidecars/jira.sock
         resources: [jira]
         host: example.atlassian.net
         deployment: cloud                    # または datacenter
         # path: /jira                        # コンテキストパスの下にある Data Center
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

3. `.devcontainer/docker-compose.relay.yml` の `services:` に、`sekimore-github` と並べて足す（イメージのタグはゲートウェイと同じ）:

   ```yaml
     sekimore-jira:
       image: ghcr.io/amakata/sekimore-gw:<ゲートウェイの版>
       entrypoint: [sekimore-relay, sidecar, jira, --name=jira,
                    --socket=/run/sekimore-sidecars/jira.sock, --via=sekimore-gw]
       depends_on: [sekimore-gw]
       networks: { internal-net: {} }
       volumes: [sekimore-sidecars:/run/sekimore-sidecars]
       cap_drop: [ALL]
       security_opt: ["no-new-privileges:true"]
       read_only: true
       restart: unless-stopped
   ```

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

## 権限

ターゲットごとに 1 つずつ与える。どれも他を含まない。

| 名前 | コマンド |
|---|---|
| `read` | `issue show`、`issue list`、`issue search` |
| `comment` | `issue comment` |
| `transition` | `issue transitions`、`issue transition` |
| `update` | `issue update` |
| `create` | `issue create` |

## ターゲットの設定

| キー | 意味 | 書かないとき |
|---|---|---|
| `project` | Jira のプロジェクトキー | 必須 |
| `read_types`、`read_labels` | この種別の課題／このラベルのどれかを持つ課題だけ読む | すべて |
| `read_exclude_types`、`read_exclude_labels` | これらは読まない | なし |
| `write_types`、`write_labels`、`write_exclude_types`、`write_exclude_labels` | 同じことを comment・transition・update・create に | すべて／なし |
| `transitions` | 許すトランジションの名前 | ワークフローが出すものすべて |
| `fields` | `update` が変えてよいフィールド（`summary`、`description`、`labels`、`priority`、`assignee`、`customfield_…`） | `update` は拒否 |
| `create_types` | `create` が作れる課題の種別 | `create` は拒否 |

除外は許可に勝つ。update で除外されたラベルを外すこと、読めない課題を読めるようにすることはできない。`project`、`status`、`issuetype` は update できない。種別とラベルの名前は大文字小文字を区別せずに比べる。Jira と違う書き方でも絞り込みと除外は効く。

## ターゲットに閉じ込めるしくみ

- 検索: エージェントの JQL は `project = "OPS" AND <読みの絞り込み> AND (<エージェントの条件>) ORDER BY <その並び>` として送る。括弧の釣り合わない、または閉じていない文字列のある JQL は拒否する。返ってきた課題は関所がもう一度確かめる。
- 課題は呼び出しの時点でどこにあるかで確かめる。別のプロジェクトに移された課題は移った先に従う。書き込みの前に関所がサイドカーに課題の場所を聞き（`/locate`）、ターゲットの外なら拒否する。サイドカーは書く直前にもう一度読み、id で書く。
- Jira が返すものは信頼できないテキスト。エージェントのガイドにそう書いてある。
- 資格情報は秘密ストアにあり、呼び出しごとに送られ、dev には届かない。サイドカーは関所の 443 パススルーを通って `host` にだけ届く。`host` には資格情報なしで dev からも届く（[sidecar-protocol.md](sidecar-protocol.md#built-in-sidecars)）。

## 使う Jira API

`path` を書くと（Data Center のみ。`path: /jira`）、下の呼び出しはすべてその下に行く
（`https://<host>/jira/rest/api/2/…`。`sgw check` も）。サイドカーが届くのは引き続き `host` だけ。

| | Cloud | Data Center |
|---|---|---|
| サインインの確認 | `GET /rest/api/3/myself` | `GET /rest/api/2/myself` |
| 表示 | `GET /rest/api/3/issue/{key}?fields=…` | `GET /rest/api/2/issue/{key}?fields=…` |
| コメント | `GET /rest/api/3/issue/{id}/comment?startAt&maxResults` | `/2` で同じ |
| 検索・一覧 | `POST /rest/api/3/search/jql`（`jql`、`maxResults`、`fields`、`nextPageToken`） | `POST /rest/api/2/search`（`jql`、`startAt`、`maxResults`、`fields`） |
| コメント追加 | `POST /rest/api/3/issue/{id}/comment`（本文は ADF） | `POST /rest/api/2/issue/{id}/comment`（テキスト） |
| トランジション | `GET`・`POST /rest/api/3/issue/{id}/transitions` | `/2` で同じ |
| 更新 | `PUT /rest/api/3/issue/{id}`（`fields`） | `/2` で同じ |
| 作成 | `POST /rest/api/3/issue`（`fields.project.key`、`issuetype.name` など） | `/2` で同じ |
| 認証 | `Basic base64(email:api_token)` | `Bearer <個人用アクセストークン>` |
