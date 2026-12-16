<!-- reviewed-up-to: 0.3.6 -->
# 更新のしかた：版ごとに必要な変更

*[English](UPGRADING.md)*

**このガイドに載せているのは、あなたが持っているファイルの変更が必要な版だけです。**
載っていない版は、`sgw update --apply` を実行するだけで更新が完了します（0.2.52 より前は
`mise run upgrade:apply`。base 0.2.20 より前は、イメージのタグを上げて `mise run gw:recreate`）。
各版で何が変わったかは[変更履歴](CHANGELOG.ja.md)を参照してください。

**0.2 から 0.3 へ移るときは:** 先に [0.2 から 0.3 へ](#02-から-03-へ) を読んでください。

**0.2.87 より古い `sgw` で 0.2 に留まるときは:** 先に 0.2.88 を名指しで入れ（`sgw self-update --version 0.2.88`）、
それから `sgw update --apply` を実行してください。0.3.0 が出たので、そうした `sgw` でただ `sgw update --apply` を
実行すると、0.3.0 の `sgw` に入れ替わります。0.3.0 の `sgw` は 0.2 のプロジェクトに何も書かず、そう言って終わります（下の 0.2.87）。

「あなたが持っているファイル」とは、雛形から複製したファイルのことです。

| ファイル | 持ち主 |
|---|---|
| `.devcontainer/config/config.yml` | あなた。関所（sekimore-relay）の設定が書かれています。0.2.60 からは `sgw update` が書きません。 |
| `.devcontainer/config/config.sample.yml` | 0.2.60 からは**あなたのものではありません**。全キーの見本で、`sgw update` が最新に保ちます。自分のものと差分を取るために使います。 |
| `mise.toml` | あなた。ホスト側のタスクを include し、あなた自身のタスクを置きます。 |
| `.devcontainer/docker-compose.yml` | 0.3.2-beta.7 まではあなた（`sgw update --apply` が書き換えるのはタグだけでした）。0.3.2-beta.7 からは**あなたではありません**: sgw が書き直し、compose の設定は `compose.local.yml` に置きます。 |
| `.devcontainer/compose.local.yml`、`Dockerfile.local`、`devcontainer.local.json`、`scripts/post-create.local.sh` | 0.3.2-beta.7 からあなた。sgw は `compose.local.yml` を一度だけ書き、ほかは書きません（下の 0.3.2-beta.7）。 |
| `.devcontainer/sgw/` | base 0.2.20 からは**あなたのものではありません**。`upgrade:apply` が入れ替えます。base 0.2.20 より前は、`.devcontainer/scripts/sgw.sh` をあなたが持っていました。 |

## いまの版から読む場所

| いまのゲートウェイ | 読む節 |
|---|---|
| 0.0.x | [0.1.0](#010-関所-relay-が入った) 以降。関所を使わないなら、**何もする必要はありません**。 |
| 0.1.0 〜 0.1.8 | [0.1.9](#019-権限の書き方が変わった) 以降 |
| 0.1.9 〜 0.2.6 | [0.2.7](#027-projects-のボードを宣言する-破壊的) 以降 |
| 0.2.7 〜 0.2.14 | [0.2.15](#0215-秘密ストアが増えた) 以降 |
| 0.2.15 〜 0.2.18 | [0.2.19](#0219-解錠が必須になった) |
| 0.2.19 〜 0.2.21 | [0.2.22](#0222-proxy-の認証情報がストアに移った)。**上流 proxy がパスワードを要求する場合だけ** |
| 0.2.22 〜 0.2.26 | [0.2.27](#0227-タグは署名が必須になった)。**エージェントがタグを push する場合だけ** |
| 0.2.27 | [0.2.28](#0228-dependabot-アラートは任意)。**エージェントに Dependabot アラートを読ませたい場合だけ** |
| 0.2.28 | [0.2.29](#0229-解錠を自動化できるようになった)。**解錠を自動化したい場合、または AI のコミットを Verified のままにしたい場合だけ** |
| 0.2.29 〜 0.2.36 | [0.2.37](#0237-ゲートウェイに-pid-host-が要る)。**すべてのプロジェクト** |
| 0.2.37 〜 0.2.43 | [0.2.44](#0244-proxyjump-の踏み台のホスト鍵が必要になった)。**上流が `ProxyJump` の踏み台を使う場合だけ** |
| 0.2.44 | [0.2.45](#0245-gwlogin-は端末で尋ねホスト鍵が無ければ止まる)。**ゲートウェイが保存していないホスト鍵が上流に要る場合だけ** |
| 0.2.45 〜 0.2.50 | [0.2.51](#0251-poststartcommand-は-1-行-sgw-post-start-になった)。**すべてのプロジェクト。devcontainer.json の 1 行** |
| 0.2.51 | [0.2.52](#0252-mise-の層が無くなった-sgw-update---apply-が消す)。**すべてのプロジェクト: `sgw update --apply` してコミット** |
| 0.2.52 〜 0.2.54 | 下の 0.2.55。**エージェントが push 済みのブランチを書き換える場合だけ** |
| 0.2.55 〜 0.2.57 | 下の 0.2.58。**`post-create.sh` を編集した場合だけ** |
| 0.2.58 〜 0.2.59 | 下の 0.2.60。**すべてのプロジェクト: ファイルが 1 つ増えるのでコミットする** |
| 0.2.60 〜 0.2.63 | 下の 0.2.64。**`sgw check` の出力をスクリプトが読む場合だけ** |
| 0.2.64 〜 0.2.65 | 下の 0.2.66。**`sgw check` をスクリプトが実行する場合だけ** |
| 0.2.66 〜 0.2.68 | 下の 0.2.69。**`devcontainer.json` か `post-create.sh` を編集した場合だけ** |
| 0.2.69 〜 0.2.70 | 下の 0.2.71。**すべてのプロジェクト: Dockerfile に `sgw-install-ai` の行があるか確かめ、Rebuild Container** |
| 0.2.71 〜 0.2.83 | 下の 0.2.84。**自前の Squid テンプレートがある場合だけ** |
| 0.2.84 | 下の 0.2.85。**エージェントが pull request をマージする場合だけ** |
| 0.2.85 – 0.2.86 | 下の 0.2.87。**全員: 0.2.88 を名指しで入れる（`sgw self-update --version 0.2.88`）と、`sgw update` がプロジェクトを 0.2 に留める** |
| 0.2.87 | 下の 0.2.88。**0.3 に移る人だけ、先に 0.2.88 にする** |
| 0.2.x から 0.3.0 へ移る | [0.2 から 0.3 へ](#02-から-03-へ)。**すべてのプロジェクト**: 手順（0.2.88 から `sgw update --apply --to 0.3`）、「0.2 がそのまま動く」の例外、戻し方。そのあと、移行が一覧する 0.3.0-alpha.1 〜 0.3.0-beta.2 の節 |
| 0.2.86 | 下の 0.3.0-alpha.1。**`docker-compose.relay.yml` を編集した場合、または github サイドカーを使う場合だけ** |
| 0.3.0-alpha.1 | 下の 0.3.0-alpha.2。**Dockerfile で言語を入れている、または `/usr/local/share` に書く場合だけ** |
| 0.3.0-alpha.2 | 下の 0.3.0-alpha.3。**コマンドサイドカーを使う、または Actions のストレージがプライベートアドレスにある GitHub Enterprise Server を使う場合だけ** |
| 0.3.0-alpha.3 | 下の 0.3.0-alpha.4。**Web UI の `/docs` や `/openapi.json` を使う、または Web UI のアクセスログに頼る場合だけ** |
| 0.3.0-alpha.4 | 下の 0.3.0-alpha.5。**dev コンテナを Debian 13 にしたい場合、または `python -m src.maint` の `--help` や拒否の文言を読むスクリプトがある場合だけ** |
| 0.3.0-alpha.5 | 下の 0.3.0-alpha.6。**`sgw shell` で `git`、`uv`、`pip`、`dig`、`nslookup` を手で実行していた場合、または reload が `proxy.direct_egress` と `proxy.no_proxy` を反映しない前提で運用していた場合だけ** |
| 0.3.0-alpha.6 | 下の 0.3.0-alpha.7。**プレリリースを使う全員。アップグレード後にそこに挙げた点を確かめる。プロジェクト自前の Squid テンプレートがある場合は、`http_access allow allowed_destinations` を含んでいてはいけない** |
| 0.3.0-alpha.7 | 下の 0.3.0-alpha.8。**プレリリースを使う全員。先に `sgw` を上げる。`SEKIMORE_CORE=python` を書いていたら消す。エージェントが pull request をマージするなら、下の「0.2.85 から」も** |
| 0.3.0-alpha.8 | 下の 0.3.0-alpha.9。**`allow_ips` か `block_ips` に 1,024 個を超えるアドレスの範囲（`a-b`）がある場合だけ** |
| 0.3.0-alpha.9 – 0.3.0-beta.1 | 下の 0.3.0-beta.2。**Dockerfile が 0.3 の雛形由来（`sgw update --apply` で 0.3 に移した、または `sgw init` で作った）場合だけ: `sgw update --apply` が失われたものを戻す** |
| 0.3.0-beta.2 | なし。0.3.0 は 0.3.0-beta.2 の版番号を正式なものにしただけ。`sgw update --apply` |
| 0.3.0 – 0.3.2-beta.6 | 下の 0.3.2-beta.7。**全員（Web UI のポートとコミット署名）。sgw が書く `.devcontainer/` のファイルの編集は、していた場合だけ（多くのプロジェクトは Dockerfile か devcontainer.json を編集している）** |
| 0.3.2-beta.7 | 下の 0.3.2-beta.8。**macOS だけ: もう一度承認する** |
| 0.3.2-beta.8 | 下の 0.3.2-beta.9。**全員: `sgw` をホームの外に入れ直し、`sgw restart` で `config.yml` を一度承認する。Jira を使う人: `read_fields`** |
| 0.3.2-beta.9 | 下の 0.3.2-beta.10。**全員: `sgw` を入れ直し、update して Rebuild する。過去に名前を変えたプロジェクト: `sgw volumes adopt`** |
| 0.3.2-beta.10 | 下の 0.3.2-beta.11。**全員: `sgw` を入れ直し、update して Rebuild し、Docker Desktop の File sharing を絞る。Jira / Confluence / Redmine を手書きのサービスで動かしているプロジェクト: `sgw plugin install`** |
| 0.3.2-beta.11 | 下の 0.3.2-beta.12。**全員: `sgw` を入れ直し、update して Rebuild する。名前の記録がなく最初の起動を断られたとき: `sgw init --reuse-volumes`** |
| 0.3.2-beta.12 | 下の 0.3.2-beta.13。**全員: `sgw` を入れ直し、update して Rebuild する。新しい CLI のフラグは beta.13 のゲートウェイが要る** |
| 0.3.2-beta.13 | 下の 0.3.2-beta.14。**`relay.project.permissions` に無いサイドカーの操作を書いているときだけ: 先に `sgw check` を実行する** |
| 0.3.2-beta.14 – 0.3.2-beta.17 | なし。`sgw update --apply`（変更は下の 0.3.2 の節にある） |
| 0.3.2-beta.18 | なし。0.3.2 は 0.3.2-beta.18 の版番号を正式なものにしただけ。`sgw update --apply` |
| 0.3.2 – 0.3.4 | 下の 0.3.5。**端末なしで `sgw update --apply` を実行するスクリプトがあるときだけ**。なければ何もしない: `sgw update --apply`。そのあと下の行 |
| 0.3.5 | 下の 0.3.6。**新しい Redmine の権限やオプションを使うとき、または端末なしで `sgw update --apply` を実行するスクリプトがあるときだけ**。なければ何もしない: `sgw update --apply` |
| 0.3.1、または 0.2.x から 0.3.2 以降へ | 下の 0.3.2。**全員: `sgw update --migrate`、次に `--migrate --apply`（求められたら `--take-mine`）、次に `sgw update --apply --force`、最後に Rebuild Container** |

ゲートウェイの版とは別に、base 0.2.20 より前に作ったプロジェクトは、一度だけ手作業で
`.devcontainer/sgw/` に移行する必要があります。
[base 0.2.20](#base-0220-devcontainersgw-と-mise-run-upgrade) を参照してください。移行後は、
更新でまたぐこのガイドの節を `mise run upgrade` が一覧表示します（0.2.47 からは `sgw update --notes`）。

## 0.2 から 0.3 へ

0.3.0 は、gateway を Rust で書き直した、0.2 と互換の版です。**約束すること:** 0.2 のプロジェクトの
`config.yml` はそのまま動き、0.2 にあった `sgw` と `sgw-agent`（`sekimore`）のコマンドもそのまま動きます。
例外は[下の表](#02-から引き継がれないもの)のとおりで、詳しくはそれぞれの 0.3.0-alpha の節にあります。

**コマンドサイドカーは 0.3.x では試験的な機能です。** コマンドサイドカー（`relay.sidecars.<name>` のうち
`github` 以外）は 0.3 で入りました。サイドカーが宣言する権限の名前は変わることがあります（Issue #412）。
0.3.2 からやりとりの形式に版があり、gateway が話せない版のサイドカーは断られます。版の無いサイドカー
（0.3.0、0.3.1）はそのまま動きます。このリポジトリの外で作ったサイドカーは、Issue #412 が決まるまで
サポートしません。[docs/sidecar-protocol.md](docs/sidecar-protocol.md) を参照してください。

### 始める前に

- 先にプロジェクトを 0.2 の最新にし（0.2 の `sgw` で `sgw update --apply`）、上の 0.2 の節が求めることを済ませる。
  0.2.87 からの `sgw update` は 0.2 に留まり、0.3 は案内するだけ（`A newer line is out: 0.3 (newest 0.3.1) …`）。
  0.2.87 より古い `sgw` は、代わりに 0.3.0 の `sgw` に入れ替わってしまう。先に 0.2.88 を名指しで入れる:
  `sgw self-update --version 0.2.88`（0.2.56 より古い `sgw` には `self-update` が無いので、install.sh に `--version 0.2.88`）。
- コミットし、ブランチで作業する。戻すときは `git switch` で済む（下）。
- 秘密ストアを書き出し、gateway のボリュームの外に写しを持つ: `sgw store export > store.json`。
  書き出しは封をしてあるが、守るのはパスフレーズだけなので、リポジトリには入れない。
- [例外](#02-から引き継がれないもの)を読む。gateway が起動しなくなるものが 2 つある: 1,024 個を超えるアドレスの
  `allow_ips` / `block_ips` の範囲と、`rust` 以外の `SEKIMORE_CORE`。

### 移行の手順

1. **0.3 の `sgw` を入れる。** 0.2 の `sgw` はどれも 0.3.0-alpha.5 より古く、ログと反映のコマンドが 0.3 の
   gateway に対して失敗するので、`sgw` を先に上げる。
   - **0.2.87 以降の `sgw`**（[始める前に](#始める前に)のあとなら 0.2.88）なら手順 3 の
     `sgw update --apply --to 0.3` の中で入れ、それで実行し直す。それまでは 0.2 の `sgw` のまま。
   - **それより古い 0.2 の `sgw`** は `--to` を知らないので、先に 0.3 の `sgw` を版を指定して入れ、手順 2 へ:
     ```sh
     sgw self-update --version 0.3.1
     sgw --version
     ```
     `sgw self-update` は実行中の `sgw` を置き換える（0.2.56 以降）。`install.sh` でも同じものが
     sudo で `/usr/local/bin` に入る（0.3.2-beta.9 から。それより前は `~/.local/bin`）: `curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.1/install.sh | sh -s -- --version 0.3.1`
2. **`sgw update --to 0.3`**: 下見。まだ何も書かない。0.3 の `sgw` は何が動くかを出す（gateway と
   base のピン、雛形のファイル、またぐ UPGRADING の節。この節が先頭）。0.2 の `sgw` が出すのはピンだけ。0.3 の
   雛形は 0.3 の `sgw` に入っているから（0.2.88 からはそう言ってこのガイドを示す。0.2.87 はピンだけで何も言わない）。
   どちらでも、手順 3 の前に[引き継がれないもの](#02-から引き継がれないもの)を読む。`--to` が無いと、0.2 の
   プロジェクトで 0.3 の `sgw` は何も書かずにそう言う。
3. **`sgw update --apply --to 0.3`**: 0.2 の `sgw` は 0.3 の `sgw` を入れてそれで実行し直す。0.3 の
   `sgw` がピンと雛形のファイルを書き換え、ファイルと UPGRADING の節を一覧する（0.3.0-beta.2 からはこの節が先頭）。
   0.3.2-beta.7 からは雛形のファイルは sgw のもので、書き直される。編集したファイルがあると何も書かずに止まり、
   変更の移し先を示す（下の 0.3.2-beta.7）。移してから `--force` を付けてもう一度実行する。端末なら最後に
   `gateway を … で作り直します。…よろしいですか? [y/N]` と聞く。`y` なら手順 4 と 5 をやる。`N` なら自分でやる。
   端末が無いと（`--no-tty`、パイプ）聞かずに、作り直し・アンロック・Rebuild を「残っていること」に挙げて
   終了コード 0 で終わる。

   ファイルのどこを変えたかは、移る前の版の雛形と比べて見る（ここでは 0.2.88）:
   ```sh
   curl -fsSL -o /tmp/Dockerfile.0.2.88 \
     https://raw.githubusercontent.com/Amakata/sekimore-gw/v0.2.88/relay/templates/devcontainer/.devcontainer/Dockerfile
   diff /tmp/Dockerfile.0.2.88 .devcontainer/Dockerfile
   ```

   移行でまたいだ UPGRADING の節の本文: `sgw update --notes --since 0.2.88`（移る前の版。0.3.0-beta.2 以降の
   `sgw`）。移行のあとのただの `sgw update --notes` は何も出さない。ピンがもう新しい版だから。
4. **`sgw recreate`**: gateway を新しい版で作り直す。
5. **`sgw unlock`**: 作り直しで秘密ストアが開かなかったとき。
6. **Rebuild Container**（VS Code のコマンドパレット）: dev コンテナを新しい base で作り直す。手順 4 と 6 は
   両方要る。Rebuild Container だけでは古い gateway が動き続ける。
7. **`sgw verify`**: すべての項目が通り、gateway と dev がどちらもプロジェクトのピンの版を名乗る。
8. **`git status`** を見てコミットする。新しい `*.local` のファイルも含める（`git add -A`）。

### 0.2 から引き継がれないもの

| 何が | 0.3 では | 節 |
|---|---|---|
| 1,024 個を超えるアドレスの `allow_ips` / `block_ips` の範囲（`a-b`） | **gateway が起動しない**。reload なら拒否。CIDR で書く。0.3.0-alpha.9 からは `sgw config` が指摘するが、古い gateway の `sgw config` は指摘しないので、移る前に見る | 下の 0.3.0-alpha.9 |
| gateway の compose の環境変数 `SEKIMORE_CORE` が `rust` 以外（`python` は 0.3.0-alpha.7 のためのもの。0.2 は読まない） | **gateway が起動しない**。行を消す | 下の 0.3.0-alpha.8 |
| 0.3.0-alpha.5 より古い `sgw`（0.2 の `sgw` はすべて） | `sgw gw db-stats`、`sgw gw reload-follow` などログと反映のコマンドが失敗し、`sgw recreate` は起動の完了を見られない。先に 0.3 の `sgw` を入れる | 下の 0.3.0-alpha.8 |
| 0.2.73 より前の雛形のやり方で言語を入れる（利用者の `mise use -g` で入れて `installs-default` にコピーする）、または `/usr/local/share` に書く Dockerfile | 変更が要る。言語は `/opt/mise` に入る。0.2.73 以降の雛形の入れ方（言語は `/opt/mise`、Rust は `/opt/rustup`）はそのまま引き継がれる | 下の 0.3.0-alpha.2 |
| `sgw shell` で手で使う `python`、`pip`、`python -m src.maint` | ない。`sekimore-relay maint …`。`--help` と拒否の文言は argparse のものではない | 下の 0.3.0-alpha.5、0.3.0-alpha.8 |
| Web UI | `/docs`、`/redoc`、`/openapi.json` がなく、リクエストごとのアクセスログもない。読み取り専用のリポジトリは読む権限だけを示す。Squid の結果が既知でない proxy の行は、ブロックではなく `UNKNOWN` と表示する | 下の 0.3.0-alpha.4 |
| ログのデータベース | `proxy_logs` は 0.2 が捨てた行（既知でない結果、読めない行、UTF-8 でない行）も残し、新しい `note` 列に印を付ける。`firewall_blocks` は IPv6 アドレスを丸ごと残す。データベースを読むスクリプトだけが気づく | [変更履歴](CHANGELOG.ja.md) 0.3.0-alpha.9 |
| reload | 0.2 が古い値のままにしていた `proxy.direct_egress`、`proxy.no_proxy`、`resolve_deny_cidrs`、`resolve_allow_cidrs` を反映する。rename による保存も検知する | 下の 0.3.0-alpha.6、0.3.0-alpha.7 |
| Actions のストレージがプライベートアドレスにある GitHub Enterprise Server | `ci log` を拒否する | 下の 0.3.0-alpha.3 |
| 上流 proxy のスプリット DNS の名前 | Rust のリゾルバ（musl）で引く。引けなくなったら報告する | 下の 0.3.0-alpha.7 |
| まれな YAML 1.1 の書き方をした `config.yml` | 明示のタグ（`!!str`、`!`）、再帰するエイリアス、複数行に折った引用なしの値、ファイル途中の BOM、ポートや `reload` の ASCII でない数字、128 ビットを超える整数は、読み方が変わるか拒否される。見本から書いたファイルには無い | — |

### 0.2 に戻す

gateway のボリュームはそのまま残ります。秘密ストアの形式は両方の系で同じで、0.3 がログのデータベースに足す列を
0.2 は無視します。何かあったときは[始める前に](#始める前に)の写しがあります。

```sh
sgw self-update --version 0.2.88     # 0.2 の最新（0.2.88 以降）
git switch <0.2 のブランチ>            # ピンとファイルを元に戻す
sgw recreate
sgw unlock
```

そのあと Rebuild Container と `sgw verify`。

- **`sgw update --apply --to 0.2.88` は使わない。** `sgw update` は系列を下げる移行をしません。0.3.0-beta.2
  からは何も入れる前に断り、上の手順を出します。0.3.0-beta.1 の `sgw` は先に 0.2 の `sgw` を入れ、それが止まります
  （0.2.87 なら `… is not pinned to an X.Y.Z tag`、それより後なら上の手順を出して）。どちらでもプロジェクトは
  変わらず、残る `sgw` は 0.2 のものなので、そのまま `git switch` に進みます。
- **`sekimore-github` サイドカーのコンテナ。** 0.3 は gateway の隣でこれを動かし、0.2 のファイルには定義がありません。
  0.2.88 からは `sgw recreate` がこれを消します（ファイルにもう定義の無いサービスの、この compose プロジェクトの
  コンテナも一緒に）。0.2.87 の `sgw` では残り、Docker と一緒に戻ってきます。`docker compose` は
  `Found orphan containers (<project>-sekimore-github-1)` と警告します。手で消し、gateway と共有していた
  ボリュームも消します:
  ```sh
  docker rm -f <project>-sekimore-github-1
  docker volume ls -q --filter name=sekimore-sidecars-
  docker volume rm sekimore-sidecars-<id>
  ```

---

## 0.1.0 関所 (relay) が入った

**関所は opt-in です。** `config.yml` に `domain_handlers` と `relay` が無ければ関所は起動せず、
ゲートウェイは 0.0.x と同じように動きます。DNS フィルタ、ファイアウォール、Squid は変わりません。
設定キーの削除や改名はありません。`allow_domains`、`block_domains`、`allow_ips`、`block_ips`、
`proxy`、`network`、`database_path` は、いずれも引き続き解釈されます。関所を使わずに新しい版に上げるだけなら、イメージのタグを上げて
`mise run gw:recreate` を実行します。

関所を導入する場合は、[0.0.x から関所を導入する](#00x-から関所を導入する)を参照してください。

### 0.0.x から関所を導入する

関所を使うには、0.0.x の構成にないものが必要になります。関所側の構成は独立した overlay compose
ファイルにまとまっているので、追加するのは次の 3 つです。

1. `config.yml` の `domain_handlers` と `relay`
   ([`config/config.sample.yml`](config/config.sample.yml) の末尾が現在の雛形)
2. [`docker-compose.relay.yml`](examples/sgw-sample/.devcontainer/docker-compose.relay.yml) の複製。
   `devcontainer.json` の `dockerComposeFile` に、`docker-compose.yml` の**後ろ**に並べます。
   ssh-agent のマウントと使い捨ての鍵の volume はこのファイルに入っています
3. `.env.sample` を `.env` に複製し、プロジェクト名などの値を埋めたもの (上の overlay が読みます)

そのあと `mise run gw:unlock`、`gw:login`、`dev:signing-key`、`relay:verify` を順に実行します。

関所の利用をやめるには、`dockerComposeFile` から overlay を外し、`config.yml` から
`domain_handlers` と `relay` を削除します。ゲートウェイは 0.0.x と同じ動作に戻ります。

これらをすべて追加すると `.devcontainer/` は 0.0.x の構成とは大きく異なるものになるため、
**雛形を複製し直して `allow_domains` などの設定を移すほうが早いです。**

このガイドの後の節にある破壊的変更 (0.1.9、0.2.7 など) が影響するのは、0.1.x から関所を使っている構成だけです。
0.0.x から上げる場合は現在の雛形で関所を新規に設定するので、どれも該当しません。

## 0.1.9 権限の書き方が変わった

`relay.allow_tags` と `relay.allow_delete` は非推奨になりました。**関所は引き続きこれらを読みます**。
起動時に警告を出し、`relay.project` の既定値に畳み込みます。そのまま残しても動作は壊れません。
移行する場合は、次のように書きます。

```yaml
relay:
  project:
    tags: ["*"]        # 旧 relay.allow_tags: true
    delete: true       # 旧 relay.allow_delete: true
```

## 0.2.7 Projects のボードを宣言する (破壊的)

**Projects v2 を使っている場合は作業が必要です。** このプロジェクトが操作してよいボードを列挙しないと、
関所は Projects の操作を**すべて**拒否します。ボードの node ID は不透明で、所有者を示しません。
そのため一覧が無いと、上流トークンから見える任意のボードにエージェントが届いてしまいます。

```yaml
relay:
  project:
    boards:
      - { org: acme, number: 3 }       # github.com/orgs/acme/projects/3
      - { user: someone, number: 1 }   # github.com/users/someone/projects/1
```

Projects を使っていなければ、作業は不要です。

同じ版で `handler: git-relay` が `handler: github` に改名されました。旧名は
**別名として引き続き使える**ので、書き換える必要はありません。

## 0.2.13 設定の反映に窓ができた

既定値は `auto` で、これまでと同じ動作です。ただし `config.yml` は dev コンテナから書き込めるため、
**エージェントに作業を渡す前に、反映の窓を閉じてください。**

```yaml
reload: manual        # または 30m のような時間
```

```bash
mise run gw:reload-freeze    # いますぐ窓を閉じる
mise run gw:reload-status    # 窓が開いているか閉じているかを表示する
```

これらのコマンドには、`mise.toml` に `gw:reload-*` の 3 つのタスクが必要です。雛形には含まれています。

## 0.2.15 秘密ストアが増えた

`mise.toml` には解錠のタスクが、`sgw.sh` には **`gw-tty`** の分岐が必要です。`gw-tty` は、
パスフレーズのプロンプトを端末につなぎます。通常の `gw` 分岐は、stdout も端末である場合にだけ
`-t` を付けます。タスクランナーは stdout をパイプにするので、`gw-tty` が無いとプロンプトに端末が
つながりません。

両方を雛形から取り込んでください。

```bash
diff -u <base>/examples/sgw-sample/mise.toml mise.toml
diff -u <base>/examples/sgw-sample/.devcontainer/scripts/sgw.sh .devcontainer/scripts/sgw.sh
```

必要なタスクは `gw:unlock`、`gw:lock`、`gw:store-status`、`gw:passphrase` です。

## 0.2.18 ストアの控えが取れるようになった

`mise.toml` に `gw:store-export` と `gw:store-import` を追加してください。export には鍵が不要なので、
施錠中のストアでも export できます。export したものは封じられたままですが、
**それを守るのはパスフレーズだけです**。

## 0.2.19 解錠が必須になった

**上流 API トークンが秘密ストアに保存されるようになったため、ストアを解錠するまで関所は GitHub API
に届きません。** git の push と pull は SSH を使うので影響を受けません。

- ゲートウェイを作り直したとき、または再起動したときは、**毎回** `mise run gw:unlock` を実行してください。
  鍵はメモリ上にしか存在しません。
- `whoami`、`check`、`logout` は関所の制御ソケットを使うため、関所が動いている必要があります。
- 既存の `/data/relay/upstream_token` は、関所が最初に読んだときにストアへ移され、その後削除されます。
  **手作業は不要です。**

0.2.15 を飛ばしている場合は、ここから先に進めません。`gw:unlock` が無く、追加しても `gw-tty` が
無いと動かないためです。先に 0.2.15 の節を済ませてください。

同じ版で、上流が既に広告しているタグを動かす push は拒否されるようになりました。
**新しいタグの作成には影響しない**ので、リリース手順は変わりません。

## 0.2.20 タスクが gateway から来るようになった

**この作業は任意ですが、一度実施することを推奨します。** イメージが自身の `gw:*` タスクを
持つようになったため、プロジェクト側で複製を持つ必要がなくなりました。

雛形（`examples/sgw-sample/`）は既にこの構成なので、新しいプロジェクトは雛形から始められます。
既存のプロジェクトは、`gw:sync-tasks` を追加して一度実行します。

```toml
# mise.toml — これだけは自分で持つ。イメージから取り出すタスクそのものなので、イメージからは配れない
[tasks."gw:sync-tasks"]
description = "動いているゲートウェイから gw:* タスクを取り出す (gw:recreate のあとに実行する)"
run = "bash \"$SGW\" gw cat /usr/local/share/sekimore/gateway.mise.ja.toml > \"$MISE_PROJECT_ROOT/.devcontainer/gateway.mise.toml\" && echo wrote"
```

```bash
mise run gw:sync-tasks      # .en.toml でもよい。違うのは `mise tasks` の表示だけ
```

```toml
# mise.toml — gw:* のタスクは消して、自分のタスクだけ残す
[task_config]
includes = [".devcontainer/gateway.mise.toml"]

[env]
SGW = "{{config_root}}/.devcontainer/scripts/sgw.sh"
```

`mise run gw:recreate` を実行するたびに、タスクを取り出し直してください。これでタスクは常に、
動いているゲートウェイのものと一致します。上の 0.2.15 と 0.2.19 の更新で作業を誤りやすかった原因である
複製のずれは、これで起きなくなります。

`sgw.sh` は引き続きあなたが持ち、`gw-tty` を含んでいる必要があります。同梱のタスクファイルの冒頭に、
タスクが使う `sgw.sh` の 4 つの基本操作が書かれています。

**取り出したファイルはコミットしてください。** `mise` は、include するファイルが無くても
**エラーも警告も出さずに無視します**。このファイルを `.gitignore` に入れると、次にリポジトリを clone
した人の環境には `gw:*` タスクが一つも存在せず、それを知らせるものもありません。コミットしておけば、
ゲートウェイの更新が `git diff` に現れます。更新が目に見えるのはそこだけです。

## 0.2.22 proxy の認証情報がストアに移った

**この節は、パスワードを要求する社内 proxy の背後にあるゲートウェイだけが対象です。** それ以外の場合、
作業は不要です。

`config.yml` の `upstream_proxy_username` と `upstream_proxy_password`、および環境変数
`SEKIMORE_UPSTREAM_PROXY_*` は、dev コンテナから読めます。`config.yml` は worktree の中にあり、
`.devcontainer/.env` はエージェント自身の `env_file` だからです。資格情報は秘密ストアに保存してください。

```bash
mise run gw:proxy-credential -- set     # ユーザー名とパスワードを端末で尋ねる
```

そのあと、`config.yml` から 2 つのキーを、設定していた場所から 2 つの環境変数を削除し、
`mise run gw:recreate` を実行します。残しておいてもゲートウェイは**引き続き読む**ので、破壊的変更では
ありません。ただし、露出をなくすには削除する必要があります。

ストアは起動時に封じられているため、次の 2 点が生じます。

- `mise run gw:unlock` を実行するまで、Squid は上流認証**なし**で動き、ストアが解錠されると自動で
  資格情報を読み込みます。匿名のリクエストを拒否する proxy の背後でもゲートウェイは起動します。解錠前に
  ゲートウェイから proxy を通る通信が無いためです。
- `gw:proxy-credential` はゲートウェイのタスクです。`mise run gw:sync-tasks` を実行すると、include
  （[0.2.20](#0220-タスクが-gateway-から来るようになった)）経由で使えるようになります。

0.2.21 と 0.2.23 〜 0.2.26 では作業は不要です。

## 0.2.27 タグは署名が必須になった

**この節は、`tags:` の glob でエージェントにタグの push を許しているプロジェクトだけが対象です。**
それ以外のプロジェクトでは作業は不要です。

push するタグは、署名を持つ注釈付きタグオブジェクトでなければならなくなりました。`git tag -s` で、
git が対応する任意の形式（OpenPGP、SSH、X.509）で作成します。関所は、軽量タグ（`git tag v1`）と
署名の無い注釈付きタグ（`git tag -a`）を、`[remote rejected]` と理由を示すメッセージとともに拒否します。
関所が確認するのは署名が**ある**ことだけで、誰の署名かは確認しません。

dev コンテナは既にタグに署名します。`agent-setup.sh` がエージェントの SSH 署名鍵で
`tag.gpgsign true` を設定するので、そこでは `git tag -s` も素の `git tag -a` も署名付きのタグになります。
この検査が捕まえるのは、この設定を**迂回した**タグです。たとえば `-c tag.gpgsign=false` を付けて
作ったタグや、設定の無いシェルから作ったタグです。ゲートウェイ自身の最初の `v0.2.18` タグは、
このようにして push されました。

この検査を無効にするには、任意の設定の層に 1 行追加します。

```yaml
# .devcontainer/config/config.yml
relay:
  project:
    signed_tags: false          # upstreams.<domain> の下でも、repos[] の 1 件にでも書ける
```

そのあと `mise run gw:recreate` を実行します。`mise run gw:check` は、リポジトリごとの実効値
（`signed_tags=true|false`）を表示します。

0.2.23 〜 0.2.26 では作業は不要です。

## 0.2.28 Dependabot アラートは任意

**Dependabot アラートを使わないなら、作業は不要です。** この版で権限キーが 2 つ追加されました。
`security:read`（リポジトリの Dependabot アラートの一覧と詳細の表示）と、`security:dismiss`
（理由を付けてアラートを却下する、または再度開く）です。既存の設定では、どちらも付与されません。

有効にするには、次のように書きます。

```yaml
# .devcontainer/config/config.yml
relay:
  project:
    permissions:
      - security:read
      # - security:dismiss      # 脆弱性を見えなくするのは別の権限。意図して付ける
```

そのあと `mise run gw:recreate` を実行し、**さらに `mise run gw:login` をもう一度実行してください**。
alerts API には `security_events` の OAuth スコープが必要ですが、0.2.28 より前の login は
このスコープを要求していませんでした。スコープが無いと、`sekimore security alerts` は GitHub から
403 を受け取ります。

## 0.2.29 解錠を自動化できるようになった

**解錠を自動化しないなら、作業は不要です。** `mise run gw:unlock` は変わらず、パスフレーズを
保存していないホストの動作もこれまでどおりです。

`mise run gw:sync-tasks` を実行して 2 つの新しいタスクを取り込み、各ホストで一度だけ次を実行します。

```bash
mise run gw:keychain-set     # パスフレーズを尋ね、このホストの keychain に入れる
```

以後は、`mise run gw:recreate` が自動でストアを解錠します。`docker restart` のあとは、
`mise run gw:unlock-auto` を実行すれば、パスフレーズを入力せずに解錠できます。

タスクは、次の場所をこの順番で探します。`<project>` は `MISE_PROJECT_ROOT` が指すディレクトリの名前です。
そのため、1 台のホストに 2 つのプロジェクトがあっても、別々の項目になります。

| ホスト | 置き場所 | パスフレーズをこのマシンに結び付けるもの |
|---|---|---|
| macOS | Keychain。service `sekimore-gw`、account `<project>` | あなたのログイン。ログインするまで Keychain は施錠されています。 |
| Linux デスクトップ | Secret Service（`secret-tool`）。`service=sekimore-gw project=<project>` | あなたのログインセッション |
| サーバー | `/etc/sekimore/<project>.passphrase.cred` を `systemd-creds decrypt` で読む | TPM またはホスト鍵。ディスクを複製しても、使えるパスフレーズは含まれません。 |
| サーバー（最後の手段） | `/etc/sekimore/<project>.passphrase`。root 所有、モード 0600 | **何もありません。** ファイルを読める人は誰でもパスフレーズを得られます。 |

どちらの keychain も無いホストでは、`gw:keychain-set` がサーバー向けの 2 つの方法の具体的なコマンドを
表示します。`/etc/sekimore` 自体のモードは 0755 のままにしてください。タスクは、sudo を使わずに
ファイルを見つけてから初めて `sudo -n` を使い、sudo のパスワードは決して尋ねません。
`gw:recreate` がパスワードの入力待ちで止まってはならないためです。

ここでいう `/etc/sekimore` は**ホスト側**のものです。ゲートウェイのコンテナの中にも同じ名前のディレクトリが
あります（`config.yml` がそこにあります）。ホスト側のディレクトリをゲートウェイに mount しないでください。
mount すると、この設計がゲートウェイから遠ざけているパスフレーズをゲートウェイに渡すことになります。

この版で**変わらない**ことが 2 つあります。

- ゲートウェイが新たに知ることはありません。パスフレーズはホストが読み、`sekimore-relay unlock --stdin`
  にパイプで渡します。パスフレーズは引き続き制御ソケット経由で届きます。dev コンテナは制御ソケットを
  mount しておらず、ゲートウェイの中からパスフレーズを探す手段もありません。export を守るのが
  パスフレーズだけである点も変わりません。
- 最初のパスフレーズは引き続き手で入力します。`unlock --stdin` は、一度も初期化されていないストアを
  拒否します。最初のパスフレーズは思い出すものではなく決めるものであり、プロンプトが確認のために
  2 回尋ねるからです。

作り直したあともゲートウェイを施錠したままにするには、1 台のホストでもすべてのホストでも、次を実行します。

```bash
SGW_NO_AUTO_UNLOCK=1 mise run gw:recreate
```

パスフレーズのファイルを `/etc/sekimore` 以外のディレクトリで探すには、`SGW_PASSPHRASE_DIR` を設定します。

## 0.2.29 署名鍵を人につき 1 本にする

**この作業は任意で、実施しなくても何も変わりません。** `relay.signing_key` が無ければ、dev コンテナは
これまでどおり自分で署名鍵を生成します。

生成される鍵は使い捨てですが、署名鍵は使い捨てにしてはなりません。署名鍵は手作業で GitHub に登録し、
削除するとその鍵が署名したすべてのコミットから Verified バッジが外れます。鍵の volume が消えると、
鍵は作り直されるのではなく失われ、以後のコミットはすべて GitHub が知らない鍵で署名されます。
これを知らせる仕組みはありませんでした。`commit.gpgsign` は無条件に設定され、鍵が登録されているかを
確認するものが無かったためです。

置き換える手順（人につき 1 本、登録は一度だけ）は次のとおりです。

1. この用途の鍵がまだ無ければ、手元のマシンで作成します。**自分自身の署名鍵は使わないでください**。
   別の鍵にしておくことで、履歴の中で AI のコミットを見分けられます。

   ```bash
   ssh-keygen -t ed25519 -C "sekimore AI signing key" -f ~/.ssh/sekimore_signing
   ssh-add ~/.ssh/sekimore_signing          # Mac では --apple-use-keychain を付ける
   ssh-keygen -lf ~/.ssh/sekimore_signing.pub   # SHA256:… の fingerprint を表示する
   ```

2. **公開鍵**を GitHub に一度だけ登録します。Settings → SSH and GPG keys →
   New SSH key → Key type: **Signing Key** の順に操作します。

3. fingerprint を `.devcontainer/config/config.yml` に書きます。

   ```yaml
   relay:
     signing_key:
       fingerprint: "SHA256:…"     # 手順 1 のもの
   ```

   自分の他の鍵は同じ agent に入れたままで構いません。関所が dev コンテナに渡すのは、
   この fingerprint にだけ応答し、git の署名以外には何も署名しない、**絞り込んだ** socket です。
   他の鍵は見えず、この socket で認証することもできません。

4. `.devcontainer/docker-compose.relay.yml` の**両方の**サービスに socket の volume を追加します
   （雛形には既に含まれています）。

   ```yaml
   services:
     sekimore-gw:
       volumes:
         - sekimore-signing:/run/sekimore
     dev:
       volumes:
         - sekimore-signing:/run/sekimore

   volumes:
     sekimore-signing:
       name: sekimore-signing-${DEVCONTAINER_ID}
   ```

5. `mise run gw:recreate` を実行し、続けて Rebuild Container を実行します。鍵が使われていることを
   確認します。

   ```bash
   mise run gw:check     # 「署名鍵: ホストの agent にある (…)」と表示される
   ```

   dev コンテナの中では、`ssh-add -l` が**ちょうど 1 本**の鍵を表示するようになります。絞り込んだ
   socket 越しの署名鍵です。`mise.toml` に、`ssh-add -l` が成功すると失敗する 0.1.x の
   `relay:verify` タスクがある場合は、そのブロックを次の内容に置き換えてください。

   ```bash
   echo "== dev: only the gateway's filtered signing key may be reachable"
   n=$(bash "$SGW" dev ssh-add -l 2>/dev/null | grep -c . || true)
   if [ "$n" = 1 ]; then
     echo "OK: exactly one key (the signing key, via the gateway's filtered agent)"
   elif [ "$n" = 0 ]; then
     echo "OK: no ssh-agent in dev"
   else
     echo "❌ FAIL: ssh-add -l lists $n keys inside dev — the operator's keys are exposed to the AI. Reopen with: mise run vscode"
     fail=1
   fi
   ```

古い `~/.ssh/sekimore/signing_ed25519` は削除されません。この鍵は履歴に残っているコミットに署名しており、
それらのコミットの Verified バッジを保つには、公開鍵を GitHub に登録したままにしておく必要があります。

**`signing: required`** はこれとは別の、任意の設定です。有効にすると、push に含まれるコミットに
署名の無いものが 1 つでもあれば、関所は branch への push を拒否します。この検査があれば、
未登録の鍵の問題を 20 コミット早く見つけられたはずです。既定値は `optional` なので、
既存のプロジェクトの動作は変わりません。

```yaml
relay:
  project:
    signing: required     # 上流ごと、repos[] ごとにも指定できる
```

有効にするのは、手順 5 が成功してからにしてください。鍵が無い状態で有効にすると、関所はすべての push を
拒否します。

`required` は**上流 API も必要とします**。push された履歴が pack の外に出る地点で、関所はそのコミットを
上流が既に持っているかを問い合わせます。この問い合わせが無いと、delta の後ろに隠れたコミットを
pack の中から区別できません。そのためゲートウェイが解錠され（`mise run gw:unlock`）、login 済みである
必要があります。そうでない場合、push は安全側に倒れて失敗し、どの条件が欠けているかをメッセージが示します。

## 0.2.37 ゲートウェイに pid: host が要る

**すべてのプロジェクトで作業が必要です。** これまでエージェントを閉じ込めていたのは、コンテナの中だけでした。
dev の root プロセスは `ip route replace default via <ブリッジの .1>` を実行すると、Docker 自身の NAT
を通って外に出られました。ゲートウェイのフィルタはどれも通りません。0.2.37 から、ゲートウェイはホストの
`DOCKER-USER` チェーンに FORWARD 規則を 2 つ追加します。内部ブリッジからの通信はゲートウェイの居るその
ブリッジの中にしか届かず、外へ出るものは落とされます。規則の追加には `nsenter` でホストの名前空間に
入るので、ゲートウェイはホストの PID 名前空間を必要とします。

`.devcontainer/docker-compose.yml` の `sekimore-gw` サービスに `pid: host` を追加します
（雛形には含まれています）。`dev` には追加しないでください。

```yaml
services:
  sekimore-gw:
    privileged: true
    pid: host                 # dev を閉じ込める FORWARD 規則はホストの DOCKER-USER チェーンにある
```

そのあと `mise run gw:recreate` を実行します。`pid: host` が無くてもゲートウェイは起動しますが、
エージェントは閉じ込められて**いません**。

規則が入ったことは、ゲートウェイのログで確認します。

```bash
docker logs "$(bash .devcontainer/sgw/sgw.sh id sekimore-gw)" 2>&1 | grep 'FORWARD enforcement'
```

"Host-side FORWARD enforcement in place" と表示されます。`pid: host` が無いと、
"Host-side FORWARD enforcement is not in place" と理由が表示されます。

`mise run relay:verify` も迂回そのものを確かめます。dev からブリッジ自身のルーター経由のホストルートを
追加し、接続が失敗することを期待します。

0.2.30 〜 0.2.36 では作業は不要です。

## 0.2.44 ProxyJump の踏み台のホスト鍵が必要になった

**このセクションは、`config.yml` の上流の `relay.ssh_options` に `ProxyJump` があるときだけ
当てはまります。** 踏み台が無ければ作業は不要です。

これまで踏み台へのホップは、関所の ssh の既定が許す形で接続していました。0.2.44 からは踏み台を含む
すべてのホップを、上流の known_hosts に対して `StrictHostKeyChecking yes` で検証します。鍵の無い
踏み台はもう確認を求めず、通りもしません。関所経由の git は閉じる方向で失敗し、実行すべき keyscan
のコマンドを表示します。

`mise run gw:recreate` のあと、次のどちらかを 1 回実行します。

```bash
mise run gw:login          # 不足している踏み台の鍵を取り、fingerprint を見せて yes/no を聞く
```

もう一度ログインせずに鍵だけ取るなら:

```bash
docker compose exec sekimore-gw sekimore-relay keyscan <踏み台> --port <ポート>
docker compose exec sekimore-gw sekimore-relay keyscan <上流のホスト> --port <ポート> --upstream <ドメイン>
```

2 つめは踏み台を経由するので、1 つめのあとに実行します。

0.2.38 〜 0.2.43 では作業は不要です。[0.2.46](#0246-base-イメージが-sekimore-gw-に移った) も不要で、ファイルの出どころが変わったことを書いているだけです。[0.2.47](#0247-sgw-が使えるようになった) も不要で、mise のタスクの横に `sgw` が増えるだけです。0.2.48 も不要で、0.2.47 で約束したものが揃うだけです。

## 0.2.45 `gw:login` は端末で尋ね、ホスト鍵が無ければ止まる

**このセクションは、`config.yml` の上流にゲートウェイがまだ保存していないホスト鍵が要るときだけ
当てはまります。** `ProxyJump` の踏み台、あるいは鍵を一度も keyscan していない上流です。

`gw:login` は device flow の前に必要なホスト鍵を取り、端末で yes/no を尋ねるようになりました。
必要な鍵を保存できなかったとき — 尋ねて断られた、端末が無い、keyscan が失敗した — ログインは
git が使えないトークンを渡す代わりに、非ゼロで終了します。

`mise run upgrade:apply` で新しいタスクファイルを取り、もう一度 `mise run gw:login` を実行します。

質問を出さずに済ませるなら、先に鍵を取ります。

```bash
mise run gw -- keyscan <踏み台> --port <ポート> --upstream <ドメイン>
mise run gw -- keyscan <上流のホスト> --port <ポート> --upstream <ドメイン>
```

2 つめは踏み台を経由するので、1 つめのあとに実行します。

## base 0.2.19 `mise run web` が自分でポートを引く

**base 0.2.20 に上げる場合は、この節を飛ばしてください。**
[base 0.2.20 の節](#base-0220-devcontainersgw-と-mise-run-upgrade)の作業で、両方のファイルが
まるごと入れ替わります。

**この作業は任意です。** 飛ばしても、Web UI の公開ポートを変えるまでは何も壊れません。
公開ポートを変えると、古い `web` タスクは誤った場所を開きます。

古いタスクにはポートがリテラルで書かれていましたが、実際のポートを決めるのは compose ファイルです。
8090 番ポートが既に使われているプロジェクトは公開ポートを変えますが、タスクは古い番号を開き続けます。
その結果、`mise run web` は何も無い場所に行き着くか、より悪い場合は別のプロジェクトのゲートウェイに
つながります。

この変更はゲートウェイの版には結び付いていません。雛形自身のファイルだけに関わる変更で、ゲートウェイは
変わっていません。

両方のファイルを雛形から取り込んでください。`sgw.sh` に `port` 分岐が追加され、`mise.toml` の
`web` タスクがそれを呼びます。

```bash
diff -u <base>/examples/sgw-sample/.devcontainer/scripts/sgw.sh .devcontainer/scripts/sgw.sh
diff -u <base>/examples/sgw-sample/mise.toml mise.toml
```

以後、`mise run web` は開く URL を表示するので、ポートが誤っていれば黙って失敗せずに目に見えます。

## base 0.2.20 `.devcontainer/sgw/` と `mise run upgrade`

**一度だけ手作業で移行します。以後の更新は `mise run upgrade:apply` を実行するだけです。**

ホスト側のスクリプトとタスクは `.devcontainer/sgw/` に移り、あなたのものではなくなります。
`mise run upgrade:apply` はこのディレクトリをまるごと入れ替えます。中のファイルが手で編集されていれば、
上書きせずに止まります。`mise.toml` には include とあなた自身のタスクだけが残ります。

1. `FROM` が `latest` を使っている場合は、base イメージを版で固定します。`upgrade` は base と
   ゲートウェイのイメージタグを読むため、`latest` タグは更新できません。

   ```dockerfile
   FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.20
   ```

2. `upgrade.sh` をダウンロードし、実行して残りのファイルを追加します。

   ```bash
   mkdir -p .devcontainer/sgw
   curl -fsSL -o .devcontainer/sgw/upgrade.sh \
     https://raw.githubusercontent.com/Amakata/sgw-devcontainer-base/v0.2.20/share/sgw/upgrade.sh
   bash .devcontainer/sgw/upgrade.sh --sync
   ```

   スクリプトは、`mise.toml` に書くべき include と、使われなくなった古いファイルを表示します。

3. `mise.toml` から、あなた自身のタスク以外をすべて削除します。**配布されるようになったタスクを
   削除してください**。対象は `vscode`、`vscode:check`、`vscode:restore-agent-env`、`web`、`ps`、
   `down`、`dev:*`、`relay:verify`、`gw:sync-tasks` です。`mise.toml` にあるタスクは同じ名前の
   配布タスクより優先されるので、古い複製が残っていると、そのタスクへの以後の修正がすべて隠れます。
   あなた自身のタスクは残し、次を追加します。

   ```toml
   [task_config]
   includes = [".devcontainer/sgw/tasks.mise.toml", ".devcontainer/sgw/gateway.mise.toml"]

   [env]
   SGW = "{{config_root}}/.devcontainer/sgw/sgw.sh"
   ```

4. 古い配置を削除します。

   ```bash
   git rm .devcontainer/scripts/sgw.sh .devcontainer/scripts/vscode.sh .devcontainer/gateway.mise.toml
   ```

5. `mise run upgrade` を実行します。版が一覧表示され、すべて最新であると表示されれば完了です。

`gw:sync-tasks` は廃止されました。`mise run upgrade:sync` が、ゲートウェイのタスクを他の配布ファイルと
一緒に取得します。タスクの説明とスクリプトの出力は `LC_ALL` / `LC_MESSAGES` / `LANG` に従います。
言語を固定するには、`[env]` に `SEKIMORE_LANG = "ja"`（または `"en"`）を書き、
`mise run upgrade:sync` を実行します。

## base 0.2.22 `postStartCommand` が `.devcontainer/sgw/post-start.sh` を実行する

**`devcontainer.json` の 1 行を一度だけ書き換えます。** 完了するまで、`mise run upgrade` がこの作業を
表示します。

```json
"postStartCommand": "sh /workspace/.devcontainer/sgw/post-start.sh",
```

`agent-setup` は `sudo` の下で動き、`sudo` は環境変数をリセットします。そのため `.env` の変数は、
`--preserve-env=` に名前が書かれている場合にだけ届き、一覧から漏れた変数は、設定されていても黙って
無視されていました。この一覧はあなたが持つ `devcontainer.json` にあり、agent-setup が新しい入力を
得るたびに（たとえば `SEKIMORE_GUIDE_LANG`）更新が遅れていました。`post-start.sh` はコンテナにある
`SEKIMORE_*` 変数をすべて渡し、続けて `docker-init.sh` とあなたの
`.devcontainer/scripts/post-create.sh` を実行します。これは以前の 1 行と同じ処理です。
`postStartCommand` で他に実行していたコマンドは、`post-create.sh` に移してください。

`.env` にある「`--preserve-env=` に変数を追加すること」という趣旨のコメントも削除して構いません。

## base 0.2.26 credential helper の除去は `post-start.sh` が行う

**`post-create.sh` に `disable_vscode_credential_helper` がある場合は、この作業が必須です。
削除するまで、コンテナは毎回起動に失敗します。**

`.devcontainer/sgw/post-start.sh` は、VS Code 拡張が `/etc/gitconfig` と `~/.gitconfig` に書き込む
HTTPS の credential helper を、起動のたびに、あなたの `post-create.sh` より先に取り除くようになりました。
`SEKIMORE_ALLOW_CREDENTIAL_HELPER=1` を設定すれば、これまでどおり helper を残せます。

古い雛形から作ったプロジェクトは、自分の `.devcontainer/scripts/post-create.sh` に
`disable_vscode_credential_helper` を持っています。この関数と、それを呼ぶ箇所を削除してください。
base 0.2.29 からは `post-start.sh` が起動のたびに警告を表示しますが、複製を削除するまで起動は失敗し続けます。
この複製は単に重複しているだけではありません。最後が `[ "$changed" = 1 ] && echo …` なので、取り除く
ものが無いと 1 を返します。`set -e` の下ではこの戻り値で `post-create.sh` が止まり、コンテナの起動も
止まります。さらに、雛形の複製は `/etc/gitconfig` を sudo 無しで書き換えていたため、システム側の
helper を一度も取り除けていませんでした。

## base 0.2.28 `gh` が無くなった

**この節は、あなたが実行するものが `gh` を呼んでいる場合だけが対象です。**

GitHub CLI はイメージから削除されました。`gh` は、関所の 443 passthrough を通って `api.github.com`
に届いていました。この経路はリクエストを読まずに転送するため、トークンを持つ `gh` は、関所が課す
操作ごとの権限をまったく受けずに GitHub を操作できました。たとえば `config.yml` で `pr:merge` を
拒否しても `gh pr merge` は止まらず、プロジェクト外のリポジトリも操作できました。

`sekimore` は同じ操作をエージェント API 経由で行います。そこでは関所が各操作をプロジェクトの設定と
照合し、記録します。

| 代わりに | 使うもの |
|---|---|
| `gh pr create` | `sekimore pr create --head <branch> --base <base> --title T --body="…"` |
| `gh pr merge` | `sekimore pr merge --number N` |
| `gh pr view` / `gh pr checks` | `sekimore pr status --number N` |
| `gh issue create` | `sekimore issue create --title T` |
| `gh run view` / `gh run view --log` | `sekimore ci jobs --number N` / `sekimore ci log --number N` |
| `gh release create` | `sekimore release create --tag vX.Y.Z` |

その他のコマンドは `sekimore guide` に一覧があります。自分のスクリプトが `gh` を必要とする場合は、
そのスクリプトを実行する環境に `gh` をインストールしてください。ただし、`gh` が行う操作は関所から
見えず、拒否することもできません。

## base 0.2.40 dev コンテナが上流プロキシを知るようになった

**この節は、`config.yml` に `proxy.upstream_proxy` を設定している場合だけが対象です。**

これまで dev 側は上流プロキシの存在を知らず、`curl`・`pip`・`npm`・言語のランタイムといった通常の
通信は、ゲートウェイの Squid と上流プロキシを通らずに直接出ていました。ゲートウェイがプロキシの
環境変数を書き出すようになり、dev がそれを読み込みます。

- ゲートウェイが `/etc/profile.d/sekimore-proxy.sh` と、`/etc/environment` の
  `# sekimore-proxy begin` / `# sekimore-proxy end` に挟まれた同じ内容を書く。中身は `HTTP_PROXY`、
  `HTTPS_PROXY`、`NO_PROXY` と、それぞれの小文字版。`NO_PROXY` には `domain_handlers` の宛先、
  運用者が書いた `proxy.no_proxy`、`localhost`、`127.0.0.1`、`sekimore-gw` が入る
- base 0.2.40 が `/etc/skel/zsh-rc.d/10-sekimore-proxy.zsh` を追加し、このファイルを読み込む。
  Debian の zsh は `/etc/profile.d` を読まず、Claude Code や `docker exec` は非ログインシェルで
  動くため、dev のすべてのシェルに行き渡らせるのは rc.d の役目

**プロジェクトが独自に `HTTP_PROXY` を設定している場合** — `devcontainer.json`、compose ファイル、
`post-create.sh`、プロジェクト固有の zsh rc.d のいずれであれ — それを外すか、ゲートウェイの値と
揃えてください。値が 2 種類あると、あるプロセスはプロキシに届き、別のプロセスは届かないという、
気づきにくい壊れ方になります。`10-` より後ろの番号の snippet は依然として勝つので、意図的な上書きは
そのまま動きます。

やること:

```bash
mise run gw:recreate       # ゲートウェイがファイルを書く
```

そのあと **Rebuild Container**（VS Code のコマンドパレットで `Dev Containers: Rebuild Container`）。
rc.d の snippet が入るのはこの作り直しのときです（post-create が `/etc/skel/zsh-rc.d/` を複製するのは
作成時だけです）。

確認:

```bash
env | grep -i proxy        # dev 内: HTTP_PROXY、HTTPS_PROXY、NO_PROXY と小文字版
mise run relay:verify      # ホスト側
```

`relay:verify` に `== dev: the upstream proxy is used for ordinary traffic` が増えました。上流
プロキシが未設定なら `SKIP` になります。ゲートウェイが古く egress の方針を報告しない場合も `SKIP`
です（そのゲートウェイは `HTTPS_PROXY` も書かないので、まだ確認すべきものがありません）。設定
されている場合は、dev に `HTTPS_PROXY` があること、およびそれを迂回する要求（`curl --noproxy '*'`）
が `allow_domains` のホストに届かないことを確認します。`proxy.direct_egress` が `deny` なのに
届いた場合は **FAIL** です（dev がプロキシを通らずに外へ出られる）。`allow` の場合は失敗ではなく
警告になります。

## 0.2.46 base イメージが sekimore-gw に移った

作業は不要です。dev コンテナの base イメージ（`ghcr.io/amakata/sgw-devcontainer-base`）は sekimore-gw
リポジトリの `base/` から作り、同じタグで出すようになりました。0.2.46 からは base もゲートウェイと同じ
版番号を持ちます（base は 0.2.43 → 0.2.46 に飛び、base の 0.2.44 と 0.2.45 はありません）。
`mise run upgrade` は両方が一緒に動くことを示します。

配布ファイル（`.devcontainer/sgw/`）はそのリポジトリの `base/share/sgw/` から、このガイドはその最上位から
取るようになりました。0.2.43 以前の `upgrade.sh` は旧 `Amakata/sgw-devcontainer-base` リポジトリを見に
行きますが、そのリポジトリは archive 済みのまま新しいファイルを持つ `v0.2.46` タグを持っているので、
`mise run upgrade:apply` は一度そこを経由し、以後は新しい場所から読みます。

その経由先は 0.2.46 で、まだ mise の層があります。続けて `mise run upgrade` / `upgrade:apply` で 0.2.51
以降に上げ、下の 0.2.52 の節で mise の層を `sgw` に置き換えます。0.2.44 より前のプロジェクトからは 1 段ではなく 2 段です。

## 0.2.47 sgw が使えるようになった

作業は不要です。mise のタスクはこれまでどおり動きます。この版で無くなるものはありません。

新しいのは、ホスト側の運用者の道具 `sgw` です。タスクの横に置くバイナリとして配ります。
インストールすると、プロジェクトのディレクトリから使えます。

```bash
curl -fsSL https://github.com/Amakata/sekimore-gw/releases/latest/download/install.sh | sh
```

```bash
sgw check       # 関所の設定と状態
sgw verify      # プロジェクトの受け入れ検査
sgw unlock      # 秘密ストアを解錠する
sgw recreate    # イメージを pull してゲートウェイを作り直す
sgw --help      # サブコマンド一覧
```

`init` と `update` はこの版には入っていません。プロジェクトの用意と更新は、これまでどおり mise の
タスクで行います。0.2.48 からは Release にバイナリが載るので、上のインストール行が動き、`sgw init` /
`sgw update` が使えます。

## 0.2.51 postStartCommand は 1 行 `sgw-post-start` になった

**すべてのプロジェクト: `.devcontainer/devcontainer.json` の 1 行。** dev コンテナの起動時の処理が
イメージの中に移りました。`sgw-agent setup`（agent-setup.sh を関所のバイナリに移植したもの、#257）が
スクリプトのしていたこと — DNS とゲートウェイへの経路、proxy 環境、鍵、プロジェクトトークン、
known_hosts、`~/.ssh/config`、git の署名設定、エージェントのガイド、VS Code の credential helper の除去 —
を行い、`sgw-post-start` がそれを root の環境そのままで実行し、続けて `docker-init.sh`、プロジェクトの
`post-create.sh` を実行します。`postStartCommand` は次の 1 行です。

```json
"postStartCommand": "sgw-post-start",
```

無ければ `sgw update` がこの行を示します。`sh /workspace/.devcontainer/sgw/post-start.sh` のままでも
起動はします（この base ではそのスクリプトが `sgw-post-start` に処理を渡します）。行を変えたら
`.devcontainer/sgw/post-start.sh` は消してかまいません。

プロジェクト側でほかに変わるものはありません。`sekimore` は `sgw-agent` の旧名として動き続けます。
base の pin を上げたら、base が変わるときの常で Rebuild Container が要ります。

## 0.2.52 mise の層が無くなった。`sgw update --apply` が消す

**すべてのプロジェクト: `sgw update --apply` を実行して、コミットする。** ホスト側の mise タスク
（`.devcontainer/sgw/` の `tasks.mise.toml`、`gateway.mise.toml`、`sgw.sh`、`upgrade.sh`、`vscode.sh`、
`post-start.sh`、`MANIFEST`）は配布されなくなりました。していたことは全部 `sgw` のコマンドです（`sgw --help`）。
この版の `sgw update --apply` は、

- `.devcontainer/sgw/` を消す（それらのファイルしか無いときだけ）
- `mise.toml` から `.devcontainer/sgw/` の `includes` と `SGW` の行を消す。自分のタスクは残る。
  自分のものが何も残らなければそう言う: `git rm mise.toml`
- `postStartCommand` がまだ `.devcontainer/sgw/post-start.sh` を指していれば `sgw-post-start` の 1 行にする（そのファイルは消える）
- `.devcontainer/` の隣に `sgw.toml` を書く。sgw が書いた雛形ファイルの記録で、以後の更新で
  「あなたが編集したファイル」と「新しい版が変えるファイル」を見分ける

ホストに `mise run …` はもうありません。dev コンテナの中の `mise` はそのままです。


## 0.2.55 fast-forward にならない push は拒否される

関所は、ブランチを今の先端の子孫でないコミットに動かす push（rebase、reset、push 済みコミットの amend）を、
リポジトリが許可していない限り拒否するようになりました。以前はそのまま通し、上流のブランチ保護に任せていました。

エージェントが push 済みのブランチを書き換える運用でなければ、作業はありません。書き換える場合は、
書き換えた履歴を新しいブランチとして push する（`refs/for/<base>` が作る）か、許可します:

```yaml
relay:
  project:
    force_push: true        # または delete と同じく上流ごと / repo ごと
```

`sekimore-relay check` が repo ごとに `force_push=` を出します。

## 0.2.58 post-create.sh のガードが署名鍵を通す

雛形の `.devcontainer/scripts/post-create.sh` は、正しく構成したコンテナをすべて止めていました。
ガードが、AI の署名鍵を列挙する関所の signing agent を運用者の転送された鍵と取り違え、
`postStartCommand` が exit 1 で終わっていました。いまのガードは `SEKIMORE_SIGNING_KEY` 以外の鍵でだけ止まります。

`post-create.sh` を編集していなければ作業はありません。編集していないものは `sgw update --apply` が置き換えます。
編集したものには新しい雛形が `post-create.sh.sgw-new` として隣に置かれます。ガードの `signing_fp=` と
`if keys=…` の行を手で取り込み、`.sgw-new` を消してください。

## 0.2.60 config.yml はあなたのもの、config.sample.yml が雛形

`.devcontainer/config/config.yml` は 2 つの役をしていました。あなたが編集するファイルと、
`sgw init` が書く雛形です。そのため `sgw update --apply --force` がこれを上書きしていました。
権限の一覧・リポジトリの一覧・許可ドメインが入っているので、失うとエージェントは GitHub に
届かなくなります。2 つの役を 2 つのファイルに分けました。

| ファイル | 持ち主 |
|---|---|
| `.devcontainer/config/config.sample.yml` | **あなたのものではありません。** 全キーと既定値の見本。`sgw update` が最新に保ちます。 |
| `.devcontainer/config/config.yml` | あなた。`sgw update` は `--force` の有無によらず書きません。 |

この版で最初に `sgw update --apply` を実行したとき、見本が書かれます。コミットしてください。

```
sgw update --apply
git add .devcontainer/config/config.sample.yml sgw.toml
git commit
```

`sgw.toml` は `config.yml` に代えて見本を記録します。`config.yml` は記録すべきではありませんでした。
記録していた sha は雛形のもので、あなたのファイルとは違うため、`config.yml` は常に「変更済み」と
読めてしまっていました。

以前の更新で `.devcontainer/config/config.yml.sgw-new` が隣に残っていれば、消してください。
雛形の `config.yml` とあなたのファイルの両方が変わったときに `update` が置いていたものです。
今後はこれに代えて見本が最新に保たれます。

以後は、更新のたびに 2 つの差分を取れば、その版で何が増えたか分かります。

```
diff .devcontainer/config/config.yml .devcontainer/config/config.sample.yml
```

`sgw init` は両方を書くので、新しいプロジェクトはこれまで通り動く `config.yml` を得ます。

## 0.2.64 設定の一覧が `sgw check` から `sgw config` に移った

`sgw check`（`sekimore-relay check`）は設定と状態を一緒に出していました。いまは 2 つのコマンドに分かれています。

| コマンド | 出すもの |
|---|---|
| `sgw config`（`sekimore-relay config`） | 設定を解決した結果: 上流、宛先、権限、リポジトリ、ボード。ネットワークを使いません。 |
| `sgw check`（`sekimore-relay check`） | 状態だけ。人の対応が要る状態があれば exit 1 で終わります。 |

`sgw verify` は、通った項目を 1 行で出し、失敗と警告だけ詳しく出します。

`check` の出力をスクリプトが読んでいなければ作業はありません。`check` から設定の行（権限、`force_push=`、
`egress:`）を読んでいたスクリプトは `config` を読むようにしてください。`check` を実行するスクリプトは、
状態が赤のとき exit 1 になることを前提にしてください。

## 0.2.66 値が無いと `sgw check` が exit 1 で終わる

人ごとの値（`values:`）が missing / locked / unavailable のとき赤になり、`check` は exit 1 で終わり、
`sgw verify` は警告します。そのような値があっても exit 0 を前提に `check` を実行していたスクリプトは、
値を設定する（`sgw var set <name>`）か、exit 1 を前提にしてください。

## 0.2.67 言語をイメージに焼き込めるようになった

作業はありません。プロジェクトの Dockerfile で、base の読み取り専用の system ディレクトリ
`/opt/mise` に言語を入れられるようになりました。[docs/languages.ja.md](docs/languages.ja.md) を参照してください。

更新後、`sgw verify` が「`codex` が mise-store ボリュームの古いコピーだ」と警告することがあります。
それを消すコマンドが表示されます。

## 0.2.68 ビルド済みの言語イメージ

作業はありません。ビルド済みの PHP 8.3 と Python 2.7 のイメージ（`ghcr.io/amakata/sgw-lang-<lang>`）を
プロジェクトのイメージに取り込めるようになりました。[docs/languages.ja.md](docs/languages.ja.md) を参照してください。

`sgw update` は、プロジェクトの Dockerfile の `sgw-lang-*` タグについても、追従する系列内の新しい版を
表示し、`--apply` で書き込むようになりました。

## 0.2.69 ホストの資格情報を dev に渡さない

雛形の `.devcontainer/devcontainer.json` は、dev がホストに資格情報を問い合わせないよう VS Code に指示する
ようになりました。Docker の資格情報ヘルパー（ホストのレジストリのログイン）、Git の資格情報ヘルパー、
VS Code の GitHub サインインによる Git への応答を止めます。この設定が無いと、dev のどのプロセスも
ホストにそれらを問い合わせられます。設定が入るまで `sgw verify` が警告します。

`devcontainer.json` を編集していなければ作業はありません（`sgw update` が編集済みと報告するもの）。
編集した場合は `customizations.vscode.settings` に次の 4 行を足し、Rebuild Container してください。

```jsonc
"dev.containers.dockerCredentialHelper": false,
"dev.containers.gitCredentialHelperConfigLocation": "none",
"git.terminalAuthentication": false,
"github.gitAuthentication": false
```

base 0.2.67 〜 0.2.68 では、mise-store ボリュームをマウントすると `~/.local/share/mise` が root のものになり、
雛形の `mise reshim` が `postStartCommand` を止めることがありました。base が利用者の mise のディレクトリを作り、
`sgw-post-start` がディレクトリを取り戻すようになりました。`post-create.sh` を編集した場合は、
`mise reshim` が失敗しても止まらないようにしてください。

```sh
mise reshim || echo "WARNING: mise reshim failed; check who owns ~/.local/share/mise"
```

Dockerfile で mise を `/opt/mise` に移した場合は、利用者のディレクトリも利用者として作ってください。

```dockerfile
RUN mkdir -p "$HOME/.local/share/mise/installs" "$HOME/.local/share/mise/shims"
```

## 0.2.71 Claude Code・Codex・skills はあなたのイメージが入れる

base イメージから Claude Code、Codex、Anthropic の skills（pptx、docx、xlsx、pdf）を外しました。
Claude Code と skills は公開イメージで再配布できるものではなく、Codex もそれに合わせました。
代わりに base にはスクリプト `sgw-install-ai` があり、プロジェクトのイメージをビルドするときにそれらを
ダウンロードします。

**全員。** `.devcontainer/Dockerfile` の `FROM` の後に次の行が要ります。`sgw update --apply` は、
base をこの版より先へ上げるときにこの行を足します。入っていることを確かめてコミットし、
Rebuild Container してください。

```dockerfile
USER root
RUN sgw-install-ai
USER vscode
```

この行が無いと dev コンテナに `claude` も `codex` も無く、`sgw verify` が警告します。
`sgw-install-ai claude codex skills` は指定したものだけを入れます。どれも要らなければ、更新の後で
この行を消してください。`sgw update` が足すのは 1 回だけです。

## 0.2.84 Squid のテンプレートを、雛形がマウントする場所から読む

gateway が Squid のテンプレート（`.devcontainer/config/squid/squid.conf.template`。あなたのファイル）
から生成する Squid 設定に、2 つの変更があります。

gateway は、テンプレートを `/etc/squid/templates/squid.conf.template` からも読むようになりました。
雛形の compose はここにマウントします。以前は `/etc/squid/squid.conf.template` だけを見ていたため、
雛形から作ったプロジェクトでは Squid がディストリビューション既定の設定で動き、すべてのリクエストを
拒否していました。更新後は Squid が生成した設定で動き、proxy が使えるようになります。`sgw verify` が
これを確かめます。

`resolve_allow_cidrs` の範囲や gateway 自身のネットワークにあるアドレスへのリクエストは、ほかのアドレス
と同じく `allow_domains` で決まります。生成するルールは
`http_access deny denied_destinations !allowed_destinations` で、アドレスの拒否に対する例外だけです。

**テンプレートに `http_access allow allowed_destinations` がある場合だけ:** その行を消してください。
gateway はその行のあるテンプレートを拒み、ログに行を示し、Squid の設定を書きません。宛先の
`http_access` は生成されるブロックから来るので、それを書いていないテンプレートは何もしなくて
かまいません。

## 0.2.85 pr merge が pull request の base と head を検査する

`pr merge` はマージの前に pull request を引き、これまでマージしていた次の 2 種類を拒否します。

- **base が `bases` の範囲外。** `bases` はこれまでも、pull request を開ける base と変更できる base を
  制限していましたが、ほかの base へのマージは通っていました。`repos[].bases` に無いブランチへの
  マージをエージェントに任せていたプロジェクトは、そのブランチを `bases` に加えます（glob も使えます）。
- **エージェントが自分では開けなかった head**: `push` の範囲外のブランチ、または fork のブランチ。
  他人の pull request（同僚のブランチ、依存更新のボットなど）のマージをエージェントに任せていた
  プロジェクトは、そのリポジトリに `merge_any_head: true` を設定します。

```yaml
relay:
  project:
    repos:
      - { name: Org/App, mode: read-write, bases: [main, release/*], merge_any_head: true }
```

`merge_any_head` は `delete_merged_branch` と同じく、プロジェクト全体や upstream ごとにも書けます。
エージェントが自分で開いた pull request を、`bases` にある base へマージするだけなら、何もする必要はありません。
`sekimore-relay config` はリポジトリごとに `merge_any_head=` を表示し、有効なリポジトリでは
`sgw-agent whoami` もそう表示します。

## 0.2.87 `sgw update` はプロジェクトの系列に留まる

ファイルに変えることはありません。この版から、`sgw update` は（`--apply` も、その最初に行う sgw
の入れ替えも）プロジェクトの pin が載っている系列に留まります。0.2 のプロジェクトは 0.2.x の最新に
上がり、0.3 には移りません。新しい系列が出ていれば、移るコマンド（`sgw update --to 0.3`）と先に
読む UPGRADING を 1 行で知らせます。系列を下げるには版を全桁で名指しします（`sgw update --to 0.2.87`）。
プレリリースは全桁で名指ししたときだけ入ります: `sgw update --apply --to 0.3.0-beta.2` がその `sgw`
を入れ、プロジェクトもその版に移します。0.3 にプレリリースしか無いときの `--to 0.3` は、最新のプレリリースを
示して止まります。`--version` の無い `sgw self-update` も自分の系列に留まります。

**0.2.87 より古い `sgw` は、これまでどおり系列にかかわらず最新のリリースに移ります。** 0.3.0 が
公開されたので、そうした `sgw` の `sgw update --apply` は 0.3.0 の `sgw` を代わりに入れ、それで実行し直します。
0.3.0 の `sgw` は 0.2 のプロジェクトに何も書きません。プロジェクトが 0.2 にあることと、0.2 の `sgw` を入れる
コマンドを示して、終了コード 1 で終わります。プロジェクトは変わりません。代わりに 0.2.88 を名指しで入れてください:
`sgw self-update --version 0.2.88`（または install.sh に `--version 0.2.88`）、それから `sgw update --apply`。
0.3 に移るなら [0.2 から 0.3 へ](#02-から-03-へ) を参照してください。

## 0.2.88 `sgw` は系列の間を安全に移る

ファイルに変えることはありません。0.3 に移る前に 0.2.88 にしてください: `sgw update --apply`。
0.2.87 の `sgw` は、0.3 のプロジェクトの pin を読めず（`not pinned to an X.Y.Z tag`）、
系列を下げる移動だと分かる前に自分を入れ替え、0.2 に戻した後に 0.3 のサイドカーコンテナを
残します。0.2.88 からは:

- `sgw update --to 0.3.x`（と `--notes --to 0.3.x`）は、この `sgw` が 0.3 のファイル一覧と
  UPGRADING の節を示せないことと、読む場所（0.3 系列の UPGRADING の「From 0.2 to 0.3」）を伝えます。
- `sgw update --notes --since X.Y.Z` は、その版からの UPGRADING の節を出します。
- `sgw update --to <低い系列>` は、何もインストールする前に断り、戻る手順を示します。
- `sgw recreate` は、プロジェクトの compose ファイルがもう定義していないサービスのコンテナを
  取り除きます。0.2 へ `git switch` で戻した後の 0.3 の `sekimore-github` サイドカーなど。

## 0.3.0-alpha.1 GitHub API をサイドカーで動かせる（プレリリース）

0.3 系のプレリリースです。**0.2 から来るときは** [0.2 から 0.3 へ](#02-から-03-へ) に従ってください。先に 0.3 の
`sgw`、手順の順番、引き継がれないもの、戻し方が書いてあります。

`sgw update --apply` が `.devcontainer/docker-compose.relay.yml` に `sekimore-github` サービスと
`sekimore-sidecars` ボリュームを足します。このファイルを編集していた場合は、
`docker-compose.relay.yml.sgw-new` から取り込んでください。`config.yml` で指定するまで、サービスは何もしません。

ほかにすることはありません。`relay.sidecars.github` が無ければ、0.2 と同じく gateway が API を受け持ちます。
エージェントの API 呼び出しをサイドカーに通すには、`config.sample.yml` の `relay.sidecars.github` の
ブロックを `config.yml` に写し、`sgw recreate` を実行します。

## 0.3.0-alpha.2 言語は /opt/mise に入る（プレリリース）

0.3 系のプレリリースです。入れ方は 0.3.0-alpha.1 と同じです（`--version 0.3.0-alpha.2`）。

base イメージは `/usr/local/share` を `vscode` に渡さなくなり、雛形は `installs-default` を
mise-store ボリュームに写さなくなりました。Dockerfile で 0.2 のやり方で言語を入れている、または
`/usr/local/share` に書いているプロジェクトは直す必要があります。
[0.3 に移る](docs/languages.ja.md#03-への移行)を参照してください。mise-store ボリュームに古い写しが残っていると、
イメージのものより優先されます。一度だけ空にしてください。

Dockerfile で何も入れていないプロジェクトは、することはありません。

## 0.3.0-alpha.3 サイドカーの文字列を検査する。recreate がサイドカーを起動する（プレリリース）

0.3 系のプレリリースです。入れ方は 0.3.0-alpha.1 と同じです（`--version 0.3.0-alpha.3`）。

- **コマンドサイドカー:** 追加は Rebuild Container ではなく `sgw recreate` です。`sgw recreate` が起動するのは、
  compose のサービス名が `sekimore-<name>`（`<name>` はサイドカーの名前）のものです。
- **サイドカーの作者:** `/describe` の `about` や `help` が 1 行 120 文字以内でない、または制御文字、
  bidi の上書き、`[`、`]` を含むと、gateway は拒否します（`sidecar_refused`）。
  `sidecar.py` の文字列を直して `sgw recreate` を実行してください。
- **GitHub Enterprise Server:** `ci log` は、ジョブログのリダイレクト先が公開アドレスの https のときだけ辿ります。
  プライベートアドレスの Actions ストレージは拒否されます。

コマンドサイドカーも GHES も使わないプロジェクトは、することはありません。

## 0.3.0-alpha.4 Web UI が sekimore-relay serve に移る。サイドカーの雛形は Go（プレリリース）

0.3 系のプレリリースです。入れ方は 0.3.0-alpha.1 と同じです（`--version 0.3.0-alpha.4`）。

- **Web UI:** `sekimore-relay serve` が配信し、`serve` は常に起動します。git-relay がなければ Web UI だけ動きます。
  FastAPI のページ `/docs`、`/redoc`、`/openapi.json` は無くなりました。リクエストごとのアクセスログはありません
  （debug のときだけ）。「upstream auth」の表示は unlock から最大 1 秒遅れることがあります。
  接続数に上限があります（HTTP 128、WebSocket 64）。`serve` が終了すると再起動され、ストアは再び `sgw unlock` が要ります。
- **サイドカーの雛形:** `examples/sidecar-template/` は Go になり、Dockerfile が付きました。Python 版の雛形
  （`sidecar.py`）のコピーはそのまま動きます。移る必要はありません。
- **`config.yml`:** 変えるものはありません。

これらの Web UI のページを使わないプロジェクトは、することはありません。

## 0.3.0-alpha.5 ベースイメージに Debian 13 版ができる（プレリリース）

**選ばなければ何も変わりません。** この版からベースイメージは Debian 12（bookworm）と Debian 13（trixie）の両方で出ます。

| タグ | Debian |
|---|---|
| `ghcr.io/amakata/sgw-devcontainer-base:<version>` | 12。これまでどおり。0.3 系でも 0.2 系と同じ |
| `…:<version>-bookworm` | 12。無印のタグと同じイメージ |
| `…:<version>-trixie` | 13 |

`sgw update` はプロジェクトの Debian を保ちます。`-trixie` は次の `-trixie` へ、無印は無印のまま、`-bookworm` は
`-bookworm` のまま上げます。プロジェクトが勝手に別の Debian へ移ることはありません。

- **Debian 13 にするには:** `.devcontainer/Dockerfile` のベースのタグに `-trixie` を付け
  （`FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5-trixie`）、Rebuild Container。新しいプロジェクトは
  `sgw init --debian trixie`。Debian 12 を明示するなら `-bookworm`（`sgw init --debian bookworm`）。
  この接尾辞は雛形の編集とはみなされません。`sgw update` はこれまでどおり Dockerfile を更新します。
- **Debian 13 で違うところ**（Dockerfile で足すものに関わる）:
  - `dnsutils` はありません。パッケージは `bind9-dnsutils` です（`dig` と `nslookup` は同じ。ベースにはどちらの版にも入っています）。
  - 64 ビット時刻のためにライブラリの名前が変わりました（`libssl3` は `libssl3t64` など）。OpenSSL は 3.5（3.0 から）。
    実行時ライブラリを名指しする `apt-get install` は新しい名前が要ることがあります。
  - GCC 14（12 から）は古い C コードの暗黙の宣言をエラーにします。ソースからビルドする古い言語の版（PHP、Ruby）は
    ビルドできないことがあります。新しいパッチを使うか、Debian 12 に留まってください。
  - 言語イメージ（`sgw-lang-*:…-bookworm`）は Debian 12 でビルドしたものです。`-trixie` のイメージにコピーせず、
    `mise install --system` で入れてください（[docs/languages.ja.md](docs/languages.ja.md)）。
  - `iptables` は 1.8.11（1.8.9 から）。どちらも nft バックエンドです。
- **`config.yml`、compose ファイル:** 変えるものはありません。
- **gateway のログ追尾と `maint` が Rust になる:** 追尾は専用のプロセス `sekimore-relay gateway`
  （終了すると再起動される）で動き、コンテナの起動とともに始まります。proxy の追尾は、Squid の
  `access.log` がなくても終わらず、現れるのを待ちます。`sekimore-relay maint` が
  `python -m src.maint` に代わります。後者は橋渡しとして動き続け、コマンド・オプション・出力・終了コードは
  同じですが、`--help` と拒否の文言は argparse のものではなくなります。`sgw` は gateway が持っていれば
  Rust の入口を使い、古い gateway には従来の入口を使います。プロジェクトで変えるものはありません。
  `maint` の `--help` や拒否の文言を解析するスクリプトだけ確認してください。

## 0.3.0-alpha.6 gateway イメージが小さくなり、reload が反映するものが増える（プレリリース）

**`config.yml`、compose ファイル、Dockerfile で変えるものはありません。**

- **gateway イメージの道具が減る。** `git`、Docker エンジン（`docker` クライアントは残る）、Debian の
  `python3`、`less`、`uv`、`pip`、`dig`、`nslookup` がなくなります。`sgw shell` で手で実行していた人だけに
  関わります。`dig` が答えたことは `getent hosts <名前>` が答えます。gateway 自身はこれらを使いません。
- **reload が反映するものが増え、反映できないものは名前を出す。** `proxy.direct_egress`、`proxy.no_proxy`、
  `resolve_deny_cidrs`、`resolve_allow_cidrs` を反映します（いま拒否されるアドレスで許可した名前は取り下げます）。
  再起動が要るキーは gateway のログに名前が出て、古い値がすべての箇所で保たれます。これまでは、反映された
  ように見えて反映されていませんでした。reload のあとも古い値が残ることを当てにしていたなら、再起動してください。
- **プロジェクトを新しい版に移すには `sgw recreate` と Rebuild Container の両方が要る。** Rebuild Container
  だけでは古い gateway が動き続けます（見えるようにする件は Issue #521）。
- **0.3.0-alpha.5（と 0.2.79）の訂正:** その changelog は「`direct_egress: deny` への切り替え後、reload が
  すべての許可を取り下げる」と書きましたが、この版まで取り下げられていませんでした。
- **組み込み前:** この版ではファイアウォール、DNS サーバー、Squid の管理も Rust で書かれ、検査で Python と
  突き合わせていますが、動いている gateway はまだ使いません。

## 0.3.0-alpha.7 Rust の中核が既定になる（プレリリース）

**`config.yml`、compose ファイル、Dockerfile の変更は不要。**

gateway の中核（DNS、ファイアウォール、Squid の管理、起動と反映）は、Rust（`sekimore-relay gateway` の中）で動くようになった。これまでは Python（`python -m src.main`）だった。Rust の中核は試験台で Python の中核と照合し、同じ設定から両方をコンテナで動かして比べてある。下に挙げる差を除き、同じに振る舞うはず。

**Python の中核は、この 1 版だけ選べる。** `.devcontainer/docker-compose.yml` の gateway サービスの環境に `SEKIMORE_CORE=python` を書き、`sgw recreate` する:

```yaml
  sekimore-gw:
    environment:
      - SEKIMORE_CORE=python
```

Rust の中核に戻すには、その行を消すか `rust` にして、もう一度 `sgw recreate` する。それ以外の値では gateway は起動しない。この変数は compose ファイルからだけ読む。dev コンテナから書ける `config.yml` からは読まない。次の版で Python の中核とこの変数はなくなる。

**アップグレード後に確かめること**（`sgw recreate` のあと Rebuild Container）:

- `sgw verify` が以前どおり通る
- `sgw logs`（または gateway の `docker logs`）に `Starting the gateway (Rust core)...`、`Security Gateway initialized`、`DNS server started` が出て、`Fatal error` が出ていない
- dev コンテナから `allow_domains` の名前が引け、引いた直後に接続できる。許可していない名前は引けない
- 上流プロキシを使っている場合: Squid 経由の通信がそこへ届く。資格情報をストアに封じている場合は、`sgw unlock` で保留（`sgw unlock` を示す 503）が解ける
- 反映: reload の窓が開いている間は、保存した `config.yml` が反映される（ログに `Configuration reloaded automatically`）。`sgw reload-freeze` のあとは反映されない（`Configuration file modified but not applied`）
- `sgw recreate` が数秒速くなる。`docker stop` で Rust の中核は後始末をして終わる。Python の中核は 10 秒のタイムアウトまで待たされていた

**Python の中核との違い:**

- **どう書いても保存が伝わる。** Rust の中核は `config.yml` を 1 秒ごとに見る（大きさ、時刻、inode）。Python の中核はその場での書き込みにしか反応しなかったので、名前を変えて置き換える保存（多くのエディタの安全な保存）は反映されなかった。反映されるのは、今と同じく reload の窓が開いている間だけ
- **1 秒以内の 2 回の保存**は、後の内容で 1 回として反映される。Python の中核は 2 回目を捨てていた
- **`docker stop` で後始末をする。** 中核は自分の規則を消し（既定のポリシーは DROP のままなので、止まる間に転送されるものは無い）、Squid を止める。Python の中核は後始末をせずに殺されていた
- **中核が終了すると起動し直す。** 起動に失敗したとき（たとえば既定の拒否を設定できないとき）は、コンテナを止めずに、間隔を延ばしながらやり直す。既定の拒否が入るまで DNS は応答しない。既定の拒否そのものを設定できないときは、今と同じくコンテナが止まる。落ちた中核が残した Squid は、次の起動の前に止める
- 中核自身が行う名前の解決（上流プロキシの名前、起動時の事前解決）は、glibc ではなく Rust のバイナリの resolver（musl）を使う。compose のサービス名と普通の名前は同じに引ける。アップグレード後に分割 DNS の上流プロキシの名前が引けなくなったら報告してほしい
- **0.2.84 から**（上の 0.2.84 の節を参照）: プロジェクト自前の Squid テンプレートに `http_access allow allowed_destinations` があると、起動時にその行を示して拒否される。その行を消すこと。許可した宛先のアドレス拒否は、生成される設定が自分で外す
- **プロジェクトをこの版に移すには `sgw recreate` と Rebuild Container の両方が要る。** Rebuild Container だけでは古い gateway が動き続ける（Issue #521）

## 0.3.0-alpha.8 gateway に Python がなくなる（プレリリース）

**この版へ移す前に `sgw` を上げる。** `config.yml` の変更は不要。

gateway のイメージは Debian の slim の上に作るようになり、Python を持たない。インタプリタも `uv` も Python のパッケージもない。0.3.0-alpha.7 が予備として残した Python の中核はなくなり、中核は Rust だけになった。

- **先に `sgw`。** 0.3.0-alpha.5 より前の `sgw` は gateway の中で Python を動かす。ログと反映のコマンド（`sgw gw db-stats`、`sgw gw reload-follow` など。`python -m src.maint` を呼ぶ）と、`sgw recreate` で gateway の起動を待つところ。この gateway に対しては、それらのコマンドは `sgw` を上げるよう告げて失敗し、`sgw recreate` は起動の完了を見られない。0.3.0-alpha.5 以降の `sgw` は動く。0.3 のプレリリースの `sgw` なら `sgw update --apply`（先に `sgw` を上げる）。0.2 の `sgw` はプレリリースを勧めない。0.2.87 以降なら `sgw update --apply --to <版>` で名指しして入れ、それより古ければ先に `sgw self-update --version <版>`（[0.2 から 0.3 へ](#02-から-03-へ) の手順 1）。
- **`SEKIMORE_CORE=python` は効かなくなった。** 0.3.0-alpha.7 のために `.devcontainer/docker-compose.yml` に書いていたら、`sgw recreate` の前にその行を消す。残っていると gateway は起動せず、ログに Python の中核は削除されたと出る。書かないか `rust` なら、これまでどおり起動する。テンプレートの compose ファイルからは、コメントにしてあった行を消した。
- **`sgw shell` で手で使っていたもの:** `python`、`python3`、`pip` はない（`python` は上の案内を出すだけ）。`python -m src.maint …` の代わりは `sekimore-relay maint …`、名前を引くのは `getent hosts <名前>`。
- テンプレートの `config.sample.yml` は、`python -m src.maint` と書いていたところを `sgw gw reload-follow` / `sgw gw reload-freeze` にした。`sgw update` で更新される。`config.yml` は変わらない。
- **0.2.85 から**（[0.2.85](#0285-pr-merge-が-pull-request-の-base-と-head-を検査する) を参照）: この版に含まれる。`pr merge` は、base が `repos[].bases` にない、または head が `push` の外か fork にある pull request を拒否する。そのような pull request をエージェントがマージするなら、ブランチを `bases` に足すか `merge_any_head: true` を設定する。古いサイドカーはこの gateway のマージ検査に答えられず、`sgw recreate` まで `pr merge` は案内付きで拒否される。
- **この版へ移すには、0.3.0-alpha.7 と同じく `sgw recreate` と Rebuild Container の両方が要る。**

## 0.3.0-alpha.9 1,024 個を超えるアドレスの範囲は拒否される（プレリリース）

**`allow_ips` か `block_ips` に、1,024 個を超えるアドレスを含む範囲（`a-b`）がある場合だけ。**

gateway は範囲を1つずつのアドレスに展開する。この版までは、それより大きい範囲は 1,025 個目で打ち切られ、ログに1行出るだけで gateway は起動した。`block_ips: [10.0.0.0-10.0.255.255]` は 65,536 個のうち 1,025 個だけを遮断し、残りを通していた。この版からは、そのような設定では gateway は**起動しない**。その設定への reload も拒否される（動いている規則はそのまま残る）。ログ、`sgw config`、`sgw verify` は、その項目、含むアドレスの数、代わりに書く CIDR を示す:

```
block_ips
  Value error, IP range too large: 10.0.0.0-10.0.255.255 covers 65536 addresses, more than the 1024 a range may expand to. Write it as a CIDR, which is not expanded: 10.0.0.0/16
```

アップグレードの前に、`config.yml` の `allow_ips` と `block_ips` にそのような範囲がないか確かめ（古い gateway の `sgw config` はこれを報告しない）、あれば CIDR（または複数の CIDR）に書き換える。CIDR は展開されず、上限もない。アップグレード後は、残っている範囲を `sgw config` が、それを覆う CIDR とともに報告する。1,024 個以下の範囲はこれまでどおり受け付ける。

## 0.3.0-beta.2 雛形の Dockerfile は 0.2 の言語を保つ（プレリリース）

**`.devcontainer/Dockerfile` が 0.3 の雛形で書かれた場合だけ: `sgw update --apply` で 0.3.0-alpha.2 以降に移したプロジェクト、または `sgw init` で作ったプロジェクト。** まだ 0.2 のプロジェクトは影響を受けません。

0.3 の雛形の Dockerfile は、0.2.87 のものより遅れていました。0.2.87 から移したプロジェクトは、次にイメージを
ビルドしたときに Rust のツールチェーン（`/opt/rustup`、`/opt/cargo`）を失いました。また、Python のダウンロードで
GitHub の attestation 検証を止める設定（`MISE_PYTHON_GITHUB_ATTESTATIONS=false`）が、`mise install` の
1コマンドだけでなくイメージ全体に掛かっていました。この版の雛形は、また 0.2.87 のものです（0.3 の base の上で、
違うのは `FROM` の行だけ）。

`sgw update --apply` は、ほかの雛形の変更と同じように書きます:

- `sgw` が書いたあと編集していない Dockerfile は置き換えられます。Rebuild Container すれば、ツールチェーンは戻ります。
- 編集した Dockerfile はそのままにして、新しいものを `Dockerfile.sgw-new` として隣に置きます。移る前の 0.2 の版の
  雛形を基にした三方向のマージで取り込み（[0.2 から 0.3 へ](#02-から-03-へ)の手順 3 を参照）、
  `Dockerfile.sgw-new` を削除します。移行のあとで自分で Rust を足していたなら、雛形のものを取り込むときに自分の行を外します。

そのあと Rebuild Container をして、`sgw verify` を実行します。

## 0.3.2-beta.7 sgw のファイルと自分のファイルを分けた（プレリリース）

**全員: 「この版からはほかに」（Web UI のポート、コミット署名）を読む。ほかは sgw が書く `.devcontainer/` のファイルを編集していた場合だけ。** `.sgw-new` を手で取り込む作業はなくなった。
sgw は自分のファイルを `sgw update --apply` のたびに書き直し、プロジェクトの変更はその隣の自分のファイルに置く。
sgw はそれを書かない（[docs/template.ja.md](docs/template.ja.md#自分の変更)）。

| sgw のもの（書き直す） | 変更の置き場所 |
|---|---|
| `devcontainer.json` | `devcontainer.local.json`（`sgw update --apply` が devcontainer.json に重ねる） |
| `docker-compose.yml`、`docker-compose.relay.yml` | `compose.local.yml`（Compose が重ねる。常に置く） |
| `Dockerfile` | 言語の版だけなら `compose.local.yml` の build arg。ほかは `Dockerfile.local`（`ARG SGW_BASE` / `FROM ${SGW_BASE}` で始め、`compose.local.yml` で選ぶ） |
| `scripts/post-create.sh` | `scripts/post-create.local.sh` |
| `config/config.sample.yml`、`.env.sample` | `config/config.yml`、`.env`（これまでどおり） |

`.gitignore` と `zsh-config/rc.d/99-splash.zsh` はあなたのものになった。sgw はもう書かない。

`sgw update` は編集した sgw のファイルと変更の移し先を示し、それがある間 `sgw update --apply` は何も書かずに止まる。順に:

1. `sgw update --migrate`: 何がどこへ移るかと、移したあとのファイル。プロジェクトが受け取った雛形と比べる。
   ⚠ の行（ゲートウェイ・ネットワーク・権限）と「移さない」ものを読む
2. `sgw update --migrate --apply`: `docker compose config` で設定が同じことを確かめてから、それらと移し元の sgw の
   ファイルを書く。あなたも sgw も変えたキーは、あなたの値を残す行と一緒に示す。`--take-mine <パス>` を足すとその行を書く。
   docker-compose.yml が編集のまま残るあいだ、Dockerfile は待ち、ほかのファイルは移る。移せたら `--migrate` をもう一度
   実行する（`sgw update --apply --force` は Dockerfile の変更を消す）。移さないと示したものは手で移す（または残さない）。イメージのタグや Debian だけの違いは編集とみなさない
3. `sgw update --apply`（手で移したものがあれば `--force`）: sgw のファイルがこの版のものになり、
   `compose.local.yml` があり、devcontainer.json がそれを挙げる
4. Rebuild Container、そのあと `sgw verify`。新しいファイルをコミットする

`compose.local.yml`（または sgw の compose のファイルの編集）のうち隔離を弱める設定 — ゲートウェイや
sgw のサイドカーの変更すべて、ほかのサービスではプロジェクトの外のホストのファイル、別のプロジェクトの
ボリューム、特権、ネットワーク、DNS、ポート — は、
`sgw recreate`、`sgw restart`、`sgw update --apply` が動く前に示し、ホストで確認します。端末が無いときは止まり、
付ける `--approve <hash>` を示します。承認はホストだけが持つ鍵（初めて要るときに作る。macOS では Keychain、Linux では
`~/.config/sgw/approvals.key`。macOS では以前の鍵のファイルを使わないので、その承認はもう一度確認し、プロジェクトごとの sgw の記録も
`sgw update --apply` で書き直すまで正しくないと表示される）で署名し、ゲートウェイのデータボリュームに残ります。設定が変わったときだけ改めて確認します。
`sgw verify` は承認されていない設定と、いまのファイルから作られていない動いているコンテナで FAIL に
なります（[docs/template.ja.md](docs/template.ja.md#隔離を弱める設定)）。この更新のあと初めては、compose の
ファイルがこの版と違うプロジェクト（古い雛形、ゲートウェイが読む `.env` の変数、Web UI の `"8080:8080"`）で、
ホストごとに一度確認します。`docker compose config` がプロジェクトのファイルを読めないとき、`sgw restart` と
`sgw recreate` は止まるようになりました。

この版からはほかに:

- 無くなった sgw のファイルは `sgw update --apply` がまた書く。わざと消したもの（`docker-compose.relay.yml`
  など）も戻るので、それが足すものは `compose.local.yml` で打ち消す
- `devcontainer.local.json` に書けるのは名前、`forwardPorts`（番号）、`portsAttributes`、`remoteEnv`、
  dev で動くコマンド、VS Code の拡張機能と設定だけ
  （[docs/template.ja.md](docs/template.ja.md#自分の変更)）。とくに `features` は書けない。feature が入れるものは
  `Dockerfile.local` に書く
- `sgw update --apply` は `devcontainer.local.json` による devcontainer.json の変わり方を示し、書く前に確認する。
  端末のないスクリプトは `--accept-local` を付ける。了承した内容はホストに残るので、ホスト（と clone）ごとに一度確認する
- Web UI は `127.0.0.1` にだけ公開する。`docker-compose.yml` でポートを編集していたときは、`compose.local.yml` の
  `sekimore-gw` に `ports: !override ["127.0.0.1:<port>:8080"]` と書く。`"<port>:8080"` はすべてのインタフェースで、
  `sgw verify` が警告する。`sgw web` は 127.0.0.1 を開く
- コミットの署名はホストの鍵だけで行う。`config.yml` の `relay.signing_key` を設定する。dev は鍵を作らなくなった
  （dev に残る古い秘密鍵は `sgw-agent setup` が消す）。`relay.signing_key` が無いとエージェントのコミットは無署名で、
  `sgw check` が警告し、署名を求めるリポジトリは push を拒む
- dev の `sgw-agent` は署名されたものをゲートウェイから受け取る（リリースビルド）。この版より古いゲートウェイでは
  dev がイメージ内のものを使い、そう表示する
- `sgw check` と `sgw recreate` は手で編集された sgw のファイルを示す。Rebuild Container はそれをそのまま使う

## 0.3.2-beta.8 承認の鍵が macOS のキーチェーンに移った（プレリリース）

**macOS だけ。** 承認の鍵はログインキーチェーンに置く（`/usr/bin/security` で読み書きする）。
古い `~/.config/sgw/approvals.key` は無視されるので、すべてをもう一度承認する。

- `sgw update --apply`（または `sgw recreate`）を実行し、尋ねられたものを承認する
- `sgw update --apply` までは、ホストの記録は無効と表示される。想定どおり
- `pr comments --last N` と `issue comments --last N` はこの版のゲートウェイが要る。古いゲートウェイでは CLI が終了コード 1 になる

## 0.3.2-beta.9 config.yml は申請になり、sgw はホームの外に置く（プレリリース）

**全員。** ホストで次の順に行う。

1. 版を固定した install.sh で `sgw` をホームの外に入れ直し、古いコピーがあれば消す:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.9/install.sh | sh -s -- --version 0.3.2-beta.9
   rm ~/.local/bin/sgw
   ```
   （`rm` はファイルがあるときだけ）
2. `sgw update --apply --to 0.3.2-beta.9`
3. 端末で `sgw restart` を一度実行し、`config.yml` を承認する。ゲートウェイはホストで承認された設定だけを動かす。それまではどのドメインも許さない
4. Rebuild Container
5. Jira を使う人: `--jql` で `Sprint`、`Epic Link`、`Rank` を使うなら `read_fields` に加える。`issue show` は `fields` の生の `customfield_` を表示しなくなったので、見たいものは `read_fields` に加える

この版からほかに:

- ループバックのポートは承認で尋ねなくなった。ループバックのポートの行を含めて承認した組は、もう一度尋ねられる
- `sgw` は `docker` を固定のパス（`SGW_DOCKER`）で、`unix://` のデーモンにだけ（`SGW_DOCKER_HOST`）、`DOCKER_CONFIG=/var/empty` と匿名の pull で実行する
- `sgw` が root のディレクトリにあるとき、`sgw update` はインストールのコマンドを表示する。`sgw check` と `sgw verify` はホームにあるコピーと共有ボリュームを警告する
- Jira の `--jql` は `text~`、`filter`、アプリのフィールド、古い `--next` のトークンを拒む

## 0.3.2-beta.10 sgw はプロジェクト名を予約し、ボリュームを引き取れる（プレリリース）

**全員。** ホストで次の順に行う。

1. 版を固定した install.sh で `sgw` を入れ直す（コマンドは `--proto '=https'` を引用符で囲むようになった）:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.10/install.sh | sh -s -- --version 0.3.2-beta.10
   ```
2. `sgw update --apply --to 0.3.2-beta.10`
3. Rebuild Container

この版からほかに:

- 過去に名前を変えたプロジェクトは、`sgw volumes adopt` で、別の compose プロジェクトが作ったボリュームの警告を消せる
- `sgw init` はプロジェクト名をホストの記録に予約し、ボリュームが既にある名前は `--reuse-volumes` がなければ断る
- `sgw volumes adopt` や予約のあとで古い `sgw` に戻すと、古い `sgw` はホストの記録を署名なしと見る

## 0.3.2-beta.11 sgw はプラグインを自分の compose ファイルで動かす（プレリリース）

**全員。** ホストで次の順に行う。

1. 版を固定した install.sh で `sgw` を入れ直す:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.11/install.sh | sh -s -- --version 0.3.2-beta.11
   ```
2. `sgw update --apply --to 0.3.2-beta.11`（空の `docker-compose.plugins.yml` を書き、`dockerComposeFile` に加える）
3. Rebuild Container
4. Docker Desktop の File sharing をプロジェクトのフォルダだけに絞る（Settings → Resources → File sharing）。ホームが一覧にある間、`sgw verify` は警告する

**Jira、Confluence、Redmine を手書きのサービスで動かしているプロジェクト:** `sgw plugin list` が表示する手順に従う。

1. `sgw plugin install <プラグイン>`（例: `sgw plugin install jira`）
2. `config.yml` の `relay.sidecars.<名前>.socket` を、表示されたソケットに変える
3. 古いサービスを `docker-compose.relay.yml` か `compose.local.yml` から消す
4. `sgw recreate` して承認する

この版からほかに:

- `sgw open` は VS Code を `/Applications` かシステムのパスから探す（`SEKIMORE_VSCODE_APP`、`SEKIMORE_VSCODE_CODE` で手動で指定できる）。`/bin/bash` のないホストでは実行できない

## 0.3.2-beta.12 ホストの記録が回数を持ち、プラグインが自分のルールを持つ（プレリリース）

**全員。** ホストで次の順に行う。

1. 版を固定した install.sh で `sgw` を入れ直す:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.12/install.sh | sh -s -- --version 0.3.2-beta.12
   ```
2. `sgw update --apply --to 0.3.2-beta.12`
3. Rebuild Container

**名前の記録がなく、最初の起動を断られたとき:** 名前の記録がないプロジェクトは一度断られる。`sgw init --reuse-volumes` を一度実行して、もう一度起動する。

**`sgw` を戻したあと、記録を断られるとき:** これより前の `sgw` は署名つきの回数を知らない。`sgw record reset` を実行する。

この版からほかに:

- ホストの記録は署名つきの回数を持ち、macOS のログインキーチェーンに写しを置く。戻された記録、消された記録、署名のない記録は断る。Linux にはキーチェーンがないため、戻された記録は見つけられない
- `sgw init` は、キーチェーンを読めないとき失敗して止まる
- 最初の起動は、別のプロジェクトがその名前を持つとき、このディレクトリが予約していない名前つきボリュームがあるとき、ゲートウェイが別のプロジェクトのデータボリュームをマウントしているとき、docker が応答しないとき、`DEVCONTAINER_ID` の記録を断る
- `sgw plugin install jira --as jira-legacy` で同じ種類の 2 つ目のインスタンスを動かせる。プラグインのソケットは `/run/sekimore-plugins/<name>/` の下に置く

## 0.3.2-beta.13 一覧が最後まで読め、サブ issue を扱える（プレリリース）

**全員。** ホストで次の順に行う。

1. 版を固定した install.sh で `sgw` を入れ直す:
   ```
   curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v0.3.2-beta.13/install.sh | sh -s -- --version 0.3.2-beta.13
   ```
2. `sgw update --apply --to 0.3.2-beta.13`
3. Rebuild Container

**新しい CLI のフラグは beta.13 のゲートウェイが要る:** `--after`、`--all`、`--offset`、`issue sub`、`issue create --parent` は、古いゲートウェイが理由を示して断る。使う前に update して Rebuild する。

この版からほかに:

- サブ issue のコマンドは、親のリポジトリと子のリポジトリの両方で `issue:update` を要する
- 関所・Web UI・`sgw audit` の一覧に件数の上限はない。`sgw audit --tail N` は最後の N 件、`--all` は全部

## 0.3.2-beta.14 プロジェクト全体のサイドカーのキーに、無い操作を書くと断る（プレリリース）

更新する前に `sgw check` を実行する。`relay.project.permissions` の `allow` / `deny` に、サイドカーの resource と、その種類に無い操作を組にしたキー（`jira:raed`、`jira:attachments`）を書くと、設定を読み込むときに断り、有効な操作の一覧を示す。これまでは受け付けて、何も拒否しなかった。`sgw restart` は、そうした要求を承認の前に断る。`config.yml` の綴りを直す。

## 0.3.2 0.3.1 または 0.2.x から

**0.3.1 または 0.2.x から上げる全員。** 0.3.2 は 0.3.2-beta.18 の版番号を正式なものにしたもの。各変更の詳細は上の 0.3.2-beta.7 から 0.3.2-beta.14 の節にある。プロジェクトにとってまとめると次のとおり。

- 雛形のファイル（`docker-compose.yml`、`docker-compose.relay.yml`、`Dockerfile`、`devcontainer.json`、`scripts/post-create.sh`）は sgw のもの。プロジェクト自身の変更は `compose.local.yml`、`Dockerfile.local`、`devcontainer.local.json`、`scripts/post-create.local.sh` に置く
- `config.yml` は要求: ホストで一度承認する（端末で `sgw restart`）
- ホストが自分を守る: `sgw` は `/usr/local/bin` に置き、ホストの記録は件数を持ち、隔離を弱める compose の設定はホストで承認する
- プラグイン（Jira・Confluence・Redmine）は `docker-compose.plugins.yml` から動く: `sgw plugin install`
- `relay.signing_key.fingerprint` は人ごとの `"{signing_key}"` にでき、`sgw var set signing_key` で設定する
- エージェントの GitHub コマンドは `sgw-agent github <command>`。トップレベルの形は 0.4.0 まで使える

手順。0.2.x のプロジェクトは先に 0.3 へ移す（上の「0.2 から 0.3 へ」。0.2.88 からは `sgw update --apply --to 0.3` が 0.3 の `sgw` を入れる）。そのあと:

1. 最新の `sgw`（0.3.3 以降。0.2.x のプロジェクトを渡された 0.2 の雛形に照らして読むのは、これだけ）をホームの外に入れ（`sgw self-update`、または [README](README.ja.md) の install の行）、`sgw --version` で確かめる
2. `sgw update --migrate`: 自分のファイルに何が移り、何が移らないか。⚠（ゲートウェイ、ネットワーク、権限）の行を読む
3. `sgw update --migrate --apply`: 自分のファイル（`compose.local.yml` など）を書き、変更を sgw のファイルから外す。あなたと sgw の両方が変えたキーは、あなたの値を残す行つきで示される。書くには `--take-mine <path>` を足す。ファイルが編集のまま残るあいだは `--migrate` をもう一度実行する
4. `sgw update --apply --force`: sgw のファイルが 0.3.2 のものになり、pin が動く（変更を手や `--migrate` で移したので `--force`）
5. 端末で `sgw restart`: `config.yml` と compose の設定を承認する。store が閉じていれば `sgw unlock`
6. Rebuild Container、そして `sgw verify`。新しいファイルをコミットする（`git add -A`）

移行が通る節は `sgw update --notes --since <今の版>` で読める。0.3.2-beta.N のプロジェクトはどれも要らない: `sgw update --apply`、そして Rebuild Container。

## 0.3.5 新しいホストの初回起動から、承認した設定で動く

**端末なしで `sgw update --apply` を実行するスクリプトがあるときだけ。** 自分で打つ場合、やることは変わらない: 新しいホストの最初の `y` が記録されるようになり、Reopen in Container のあとの `sgw restart` は要らなくなった。

`sgw update --apply` は、sgw のファイルが最新でも、次の start が使う gateway のデータ volume がないとき、または `config.yml` がこのホストの承認したことのないものを求めるとき、承認の確認を行う。端末がなく `--approve` / `--approve-config` もないと、これまで「最新」と答えていたところで `Approve them with …` と出て exit 1 になる。次の場合に起きる:

- 新しいホスト（`sgw init` のあとの `sgw update --apply`）と、データ volume を消したあと。承認するものがあるとき
- ホストの記録が読めず（Keychain が答えない、記録のロールバック）、`config.yml` が何かを求めるとき。gateway が動かしているものを信用できないので聞く
- `config.yml` が何かを求め、volume に設定がないとき（前の記録が失敗した、またはこの gateway では何も承認されていない）
- 端末の有無にかかわらず、記録先が他のプロジェクトのデータ volume だったとき。exit 1 になり、volume の名前を出す

スクリプトは、承認の内容を読んだうえで `--approve` と `--approve-config` を渡す（`sgw update` が見せる）か、一度端末で実行する。`config.yml` が空（`{}`、`---`、コメントだけ）のプロジェクトは何も求めず、変わらない。

## 0.3.6 Redmine の作業時間の権限、Basic 認証のオプション、プラグインの確認

**新しいものを使うとき、または端末なしで `sgw update --apply` を実行するスクリプトがあるときだけ。** 今の `config.yml` の意味は変わらない。

- **Redmine の新しい権限 `time_read` と `time_log`。** `time_read` は `time list` / `time show` / `time summary`、`time_log` は `time log` / `time update` を許す。既存の権限（`read`、`write` など）はどちらも含まず、互いにも含まない。時間を読み、記録もするターゲットには両方を書く。ないと `time` コマンドは断られる。
- **新しい資格情報オプション `basic_username` / `basic_password`**（`relay.sidecars.<name>.credentials`）。HTTP Basic 認証を求めるリバースプロキシの裏のサービス用。両方書くか両方書かない。`sgw login` が尋ねる。そのインスタンスのホストにだけ送る。**Jira と Confluence は受け付けず**、設定の読み込みで断る。両方とも自分の資格情報が `Authorization` ヘッダを使うため。
- **`sgw update --apply` が、`sgw.toml` に書かれたプラグインをこのホストに入れるか尋ねるようになった**（`sgw plugin install` と同じ）。yes なら restart と verify が同じ集合を承認する。no、または端末なしなら何も入れず、入れるコマンドを表示する。この変更の前に求めた `--approve` のハッシュを使うスクリプトは、`sgw update` を読み直す: yes は承認する集合を変える。
