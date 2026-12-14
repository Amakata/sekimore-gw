# sekimore-gw

*[English](README.md)*

[![Lint](https://github.com/Amakata/sekimore-gw/actions/workflows/lint.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/lint.yml)
[![Test](https://github.com/Amakata/sekimore-gw/actions/workflows/test.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/test.yml)
[![Docker Publish](https://github.com/Amakata/sekimore-gw/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Amakata/sekimore-gw/actions/workflows/docker-publish.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

**アカウントを渡さずに、AI エージェントに GitHub 上の作業をさせる。**

sekimore-gw（sgw）は、Docker で動く AI エージェントのためのネットワークゲートウェイです。ホストでは `sgw`、
dev コンテナの中でエージェントが使うのは `sgw-agent`。使い方のガイドは起動のたびに Claude Code の skill と
Codex の `AGENTS.md` に置かれるので、エージェントは言われなくても読む。`sgw-agent guide` は同じ文を出す。

- 1 つのコンテナに全部入り:
  - DNS フィルタ
  - IP ファイアウォール
  - HTTP プロキシ
  - git と GitHub API の relay（関所、sekimore-relay）
- 設定は 1 つの `config.yml`
- GitHub の資格情報は関所が持つ。エージェントは持たない
- 権限は操作ごと: `pr:create` は許可、`pr:merge` は拒否
- 許可した通信もブロックした通信も Web UI で見える

## トークンでは足りない理由

- コンテナの中のトークンは、エージェントに読める
- トークンはリポジトリを絞れても、操作は絞れない
- 何をしたかの記録が残らない

## 仕組み

dev コンテナから外に出る道はゲートウェイだけです。

1. `allow_domains` に無いドメインは解決されない
2. IP への直接接続はファイアウォールが落とす
3. HTTP プロキシも同じ一覧を見るので、`http_proxy` は抜け道にならない
4. `github.com` は関所に解決される。関所はホストの ssh-agent と device flow のトークンで上流に git と
   GitHub API を話す。どちらもゲートウェイから出ない
5. 関所は操作のたびにプロジェクトのリポジトリと権限を確かめ、記録する

エージェントに見えるのは ssh のホスト 1 つと API のエンドポイント 1 つで、どちらの資格情報も持ちません。

dev コンテナは `privileged`（Docker in Docker）で動き、ホストに手が届きます:

- Docker Desktop（macOS）: dev が root なのは Docker Desktop の VM の中で、Mac ではない。File sharing に
  並ぶフォルダには届くので、その一覧を絞る（下の手順 2）
- Docker Engine（Linux）: dev はホストの root で、ホストのディスクを読み書きできる。ストアのパスフレーズ、
  承認、sgw の記録、署名鍵は、ホストを攻撃しない dev に対してしか守りにならない。dev が `privileged` なしで
  動くようになる（Issue #768）までは、信頼できる dev だけをそこで動かす。`sgw check` と `sgw verify` が
  そのホストで警告する

## はじめかた

対応しているのは macOS と Linux の VS Code Dev Containers です。Windows は試していません。

必要なもの:

- Docker（macOS は Docker Desktop、Linux は Docker Engine）。ゲートウェイは `privileged` と `pid: host` で動く。
  dev コンテナをゲートウェイに縛る規則はホストのファイアウォールにあるため
- VS Code と Dev Containers 拡張

1. `sgw` を入れる。ホームの外の `/usr/local/bin/sgw` にバイナリ 1 つ。sudo がパスワードを求める
   （[理由](docs/template.ja.md#sgw-はホームの外に置く)）。スクリプトはリリースが公開する sha256 を照合する。
   手で入れるなら [Releases](https://github.com/Amakata/sekimore-gw/releases) に同じアーカイブがある:
   ```bash
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.15/install.sh | sh -s -- --version 0.3.2-beta.15
   ```
   リリースを名指しする。0.3 の安定版が出るまで、`releases/latest/` が配るのは 0.2 のスクリプトで、
   `~/.local/bin` に入れてしまう。`~/.local/bin` に古い `sgw` があれば、入れたあとで消す（スクリプトが示す）。
2. Docker Desktop（macOS）: Settings → Resources → File sharing から `/Users` を外し、プロジェクトの
   あるフォルダだけを足して（`/private`、`/tmp`、`/var/folders` は残してよい）Apply & restart する。
   privileged の dev コンテナは共有されたフォルダをどれでもマウントできるので、`/Users` があるとホーム全体を
   読み書きできる（[理由](docs/template.ja.md#docker-desktop-の-file-sharing-を絞る)）。設定は Docker Desktop の
   もので、すべてのコンテナに効く。ホームを含むあいだ `sgw verify` が警告する
3. 自分のリポジトリに雛形を書く（新しいディレクトリなら `sgw init my-project`）:
   ```bash
   cd your-project
   sgw init
   ```
4. 最小限を埋める。`.devcontainer/.env`: `GIT_AUTHOR_NAME`、`GIT_AUTHOR_EMAIL`（COMMITTER も同じ）、
   プロジェクトの名前 `DEVCONTAINER_ID` は `sgw init` がディレクトリ名（または `--name`）から書く。このホストで一意にする。
   `.devcontainer/config/config.yml`: `allow_domains`、`relay.project.repos`、`relay.project.permissions`。残りのキーは [config.sample.yml](config/config.sample.yml)
5. VS Code を完全に終了してから `sgw open` で起動し、「Reopen in Container」を選ぶ:
   ```bash
   sgw open
   ```
   ⚠️ 必ず `sgw open` で。自分の ssh-agent をコンテナに渡さないため
6. 設定を承認する。ホストのターミナルで。ゲートウェイはこのホストで承認された `config.yml` でしか動かず、
   初回起動ではどのドメインも許可せず、リレーも動かさない。ファイルを表示して確認する:
   ```bash
   sgw restart
   ```
   `config.yml` を変えるたびに同じことをする。保存しただけでは何も反映されない（[docs/template.ja.md](docs/template.ja.md)）
7. 秘密ストアを解錠する。VS Code は起動したまま、ホストのターミナルで。初回がパスフレーズを決め、
   以後は同じものを聞かれる（`sgw keychain-set` で聞かれなくなる）:
   ```bash
   sgw unlock
   ```
8. GitHub にログインする。初回だけ。トークンは秘密ストアに入る:
   ```bash
   sgw login
   ```
9. 確認する:
   ```bash
   sgw verify
   ```
10. 試す。dev コンテナのターミナルで:
    ```bash
    sgw-agent whoami            # 権限: pr:create … があり pr:merge が無い
    sgw-agent github pr merge --number 1
    # sgw-agent: denied: pr:merge is not allowed by policy
    ```

## 設定

設定は `.devcontainer/config/config.yml`。全キーの説明は [config.sample.yml](config/config.sample.yml)。このファイルは申請で、変更はホストの `sgw restart` が表示し、承認したときに反映される。

| 設定 | 効果 |
|---|---|
| `allow_domains` | エージェントが届いてよい宛先 |
| `relay.project.name` | プロジェクトの名前。エージェントのトークンはこれに対して発行され、監査の見出しになる |
| `domain_handlers` | 関所を通すドメイン: git、GitHub API、HTTPS |
| `relay.project.repos` | エージェントが触ってよいリポジトリ |
| `relay.project.permissions` | 許す操作。対象ごとにも書ける: `github: {app: {repo: Org/App, mode: read-write, allow: [...]}}` はそのリポジトリに書いたものだけを許す |
| `network.allowed_ports` | 届いてよいポート |

## コマンド

| したいこと | コマンド |
|---|---|
| 秘密ストアを解錠する。`sgw restart` / `recreate` / `login` / `var` は施錠中ならその場で聞く。sgw 以外で再起動したときは自分で実行する | `sgw unlock` |
| 解錠を自動にする | `sgw keychain-set` |
| GitHub にログインする | `sgw login` |
| 構成を確認する | `sgw verify` |
| 設定が解決した結果 / いまの状態を見る | `sgw config` / `sgw check` |
| `config.yml` の変更を反映する | `sgw restart`。上流を足した・変えたときは続けて `sgw refresh`（エージェントの ssh 設定を書き直す） |
| 片側だけ再起動・作り直す（既定はゲートウェイ、続けてサイドカーすべて）。対象の権限やほかのリレーの設定の変更はゲートウェイが要る: `sgw restart` | `sgw restart --sidecars` / `sgw recreate --gateway` |
| 新しい版に上げる | `sgw update --apply`: プロジェクトの系列 `X.Y` の最新に上げる（要ればその `sgw` を先に入れる）。新しい系列は案内だけで、移るのは `sgw update --apply --to X.Y` |
| 許可・ブロックされた通信を Web UI で見る | `sgw web` |
| エージェントの操作記録を見る | `sgw audit` |

ほかは `sgw --help`。

## オプション

| したいこと | 設定 |
|---|---|
| 企業プロキシを通す | `proxy.upstream_proxy`。パスワードは `sgw proxy-credential set` |
| 踏み台越しに GitHub に届く | `domain_handlers.<host>.ssh_options: [ProxyJump=…]` |
| 人ごとの値（踏み台のアカウント）を共有の config.yml に書かない | 値に `{name}` を書く（`ProxyJump={bastion}`）。各自が `sgw var set bastion` を実行する |
| GitHub Enterprise を使う | `domain_handlers` にそのホストを足す（`ssh_port`、`api_base`） |
| エージェントのコミットを GitHub で Verified にする | `relay.signing_key`（ホストの ssh-agent にある鍵）。GitHub に Signing Key として一度登録する。`fingerprint: "{signing_key}"` と書き、各自が `sgw var set signing_key` を実行する。設定しなければコミットは署名されない |
| Remote-SSH で繋ぐ Linux VM の上で dev コンテナを動かす | [docs/remote-ssh.ja.md](docs/remote-ssh.ja.md) |

## 向くとき、向かないとき

エージェントに次をさせたいときに向きます。

- プルリクエストは作るが、マージはしない
- このリポジトリにだけ到達する
- すべてのコミットに署名する
- HTTPS の通過に送信量の上限をかける
- すべての操作を記録する
- 上流の資格情報を持たない

エージェントに次をさせたいときには向きません。

- GitHub 以外の API に規則を課す
- リクエストの内容で判断される（TLS を終端しない）
- 宛先の制限だけを受ける（許可リストで足りる）
- GitHub に触らない

## 0.3 と 0.2

0.3.0 は 0.2 と互換です。0.2 のプロジェクトの `config.yml` と、0.2 にあった `sgw` / `sgw-agent` のコマンドは
そのまま動きます。例外、手順、戻し方は [UPGRADING](UPGRADING.ja.md#02-から-03-へ) にあります。

コマンドサイドカーは 0.3 で入った機能で、**0.3.x では試験的です**。サイドカーが宣言する権限の名前は
変わることがあります（Issue #412）。0.3.2 からやりとりの形式に版があり、gateway が話せない版のサイドカーは
断られます。版の無いサイドカー（0.3.0、0.3.1）はそのまま動きます。このリポジトリの外で作ったサイドカーは、
Issue #412 が決まるまでサポートしません。

## ドキュメント

- [docs/template.ja.md](docs/template.ja.md) — `sgw init` が書くファイル
- [docs/versions.ja.md](docs/versions.ja.md) — プロジェクトの版は 1 つ: `sgw.toml` の `[sekimore] version`。イメージのタグはすべてこれに従う
- [docs/languages.ja.md](docs/languages.ja.md) — dev コンテナの言語: 読み取り専用の system ディレクトリ、ビルド済みのイメージ、各自が足す方法
- [docs/remote-ssh.ja.md](docs/remote-ssh.ja.md) — Remote-SSH で繋ぐ Linux VM の上で dev コンテナを動かす
- [base/README.ja.md](base/README.ja.md) — dev コンテナのイメージの中身
- [relay/README.ja.md](relay/README.ja.md) — 関所の設定と権限の一覧
- [config/config.sample.yml](config/config.sample.yml) — すべてのキー
- [UPGRADING.ja.md](UPGRADING.ja.md) — 版を上げるときの作業
- [CHANGELOG.ja.md](CHANGELOG.ja.md) — 変更履歴
- [docs/paths.ja.md](docs/paths.ja.md) — 通信が通りうる経路の一覧。誰が確かめ、`sgw verify` が何を見るか
- [docs/localization.ja.md](docs/localization.ja.md) — 英語と日本語
- [docs/sidecar-protocol.md](docs/sidecar-protocol.md) — コマンドサイドカーの書き方。独自のコマンドを関所が確かめ、監査する（英語。0.3.0 では試験的な機能）
- [docs/confluence.ja.md](docs/confluence.ja.md) — Confluence サイドカー。プロジェクトが指定したスペースで、AI がページを読み、コメントし、作成・更新する（0.3.x では試験的な機能）
- [docs/jira.ja.md](docs/jira.ja.md) — Jira サイドカー。`config.yml` が名指しするプロジェクトの課題を扱う（試験的な機能）
- [docs/redact.ja.md](docs/redact.ja.md) — 組み込みサイドカーの応答で秘密をマスクする（設定しなければ無効）
- [CONTRIBUTING.md](CONTRIBUTING.md)、[RELEASING.md](RELEASING.md)

## トラブルシューティング

まず `sgw verify`。落ちた項目と打つコマンドを言います。

| 症状 | すること |
|---|---|
| 再起動や更新のあと、エージェントが GitHub に届かない | `sgw unlock` |
| dev の `ssh-add -l` に自分の鍵が並ぶ | VS Code を完全に終了して `sgw open` |
| `config.yml` を変えたのに効かない | `sgw restart` |
| エージェントに要るドメインが解決されない | `allow_domains` に足す。ブロックされた通信は `sgw web` で見える |
| 版を上げたのにゲートウェイが古い | `sgw recreate` |
| 起動時に「network … already exists」と出る | 前の dev コンテナとゲートウェイが残っている。`sgw down` で丸ごと消して開き直す |
| 起動直後に HTTP 503「the secret store is locked」が返る | 上流 proxy のパスワードが locked のストアにある。`sgw unlock` |
| 版を上げたのに dev コンテナが古い | VS Code の Rebuild Container。gateway は置き換わらない。プロジェクトを新しい版に移すには `sgw recreate` と Rebuild Container の両方が要る。版が食い違うと dev が起動時に言い（`the gateway runs …, this dev container …`）、`sgw verify` がそれぞれをプロジェクトが固定した版と比べる |
| スリープ明けや VPN のつなぎ直しの後に `Failed to connect to proxy URL`、または `sgw check` が `reach: UNREACHABLE … 500` | ネットワークが戻る前にゲートウェイが上流 proxy の名前を引いた。数秒で自動で引き直す。戻らなければ `sgw restart` |
| `sgw does not run this docker` | sgw は docker をホームの外の決まったパスからだけ動かす（PATH からは探さない）。ホームにある docker を使うなら、ホストのシェルで `SGW_DOCKER=/docker/の/絶対パス` を設定する。その場合 sgw は dev コンテナから守れない |
| `sgw does not reach the Docker daemon at …` | sgw がつなぐのは既定のソケット、Docker Desktop のもの、ホームの外の `unix://` ソケットだけ。colima、OrbStack、リモートのデーモンなら、ホストのシェルで `SGW_DOCKER_HOST`（例: `unix:///Users/me/.colima/default/docker.sock`）を設定する |

## ライセンス

Apache License 2.0 — [LICENSE](LICENSE)。
