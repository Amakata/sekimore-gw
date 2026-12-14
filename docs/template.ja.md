# プロジェクトの雛形

*[English](template.md)*

`sgw init` が書くファイル。`sekimore-gw` の内側に `sgw-devcontainer-base` で作る dev コンテナ。
実体は [relay/templates/devcontainer/](../relay/templates/devcontainer/) にあり、これは読むための写し。
`sgw` が同じファイルをそのまま持っている。手でコピーしない。

## ファイル

sgw のファイルは `sgw init` が書き、`sgw update --apply` のたびに書き直す。編集しない。
プロジェクト自身のファイルは、無いときに一度だけ書き、そのあとは書かない（#741）。

```
<あなたのプロジェクト>/
├── sgw.toml                        # プロジェクトの版（[sekimore] version）と、sgw が書いたファイルの記録（docs/versions.ja.md）
└── .devcontainer/
    ├── devcontainer.json           # sgw のもの: 雛形と devcontainer.local.json から作る。VS Code が dev に渡すホストの資格情報も止める（#392）
    ├── docker-compose.yml          # sgw のもの: dev と sekimore-gw の 2 サービス。SGW_BASE は Dockerfile.local が使うベースイメージ
    ├── docker-compose.relay.yml    # sgw のもの: sekimore-relay 用の overlay（agent ソケットのマウント、鍵のボリューム）
    ├── docker-compose.plugins.yml  # sgw のもの: プラグインのサービス。sgw.toml の [plugins] から書く（`sgw plugin install`、#743。無ければ services: {}）
    ├── compose.local.yml           # あなたのもの: sgw のファイルに重ねる compose 設定（常に置く。最初はコメントだけ）
    ├── Dockerfile                  # sgw のもの: FROM sgw-devcontainer-base に、sgw-install-ai（Claude Code・Codex・skills）と /opt/mise に読み取り専用で入れる言語の版
    ├── Dockerfile.local            # あなたのもの（任意）: 自分のイメージ。compose.local.yml で選ぶ
    ├── devcontainer.local.json     # あなたのもの（任意）: devcontainer.json に重ねる
    ├── .env.sample                 # sgw のもの: sgw init が .env に写す
    ├── .env                        # あなたのもの: プロジェクトの名前 DEVCONTAINER_ID を sgw init が書く（下）
    ├── .gitignore                  # あなたのもの
    ├── config/
    │   ├── config.sample.yml       # sgw のもの: 全キーと既定値の見本
    │   ├── config.yml              # あなたのもの: sgw init が見本から写し、プロジェクトの名前を入れる
    │   └── squid/
    │       └── squid.conf.template # sgw のもの
    ├── scripts/
    │   ├── post-create.sh          # sgw のもの: zsh rc.d を展開し、agent 転送を検出する（ERROR で止まる）
    │   └── post-create.local.sh    # あなたのもの（任意）: post-create.sh の最後に実行する
    └── zsh-config/
        └── rc.d/                   # あなたのもの: プロジェクト自身の zsh 設定
```

プロジェクトの名前（#776）は `.env` の `DEVCONTAINER_ID`。ボリュームの名前になる（`gateway-data-<名前>`、
`sekimore-signing-<名前>` など）ので、同じホストで同じ名前のプロジェクトはゲートウェイのデータを共有してしまう。
`sgw init` はディレクトリ名をボリューム名に使える形にして付ける（`My Project.v2` → `my-project.v2`。何も残らない名前は
`project-<パスのハッシュ>`）。`--name` で指定もできる。このホストの別のプロジェクトの名前（別のディレクトリで記録済み、または別の compose プロジェクトが `gateway-data-<名前>` を作っている）は断る。`sgw init` は書いた名前をそのディレクトリのものとしてホストの記録に残すので（#807）、どちらもまだ起動していなくても、同じ名前のディレクトリの 2 つ目は断る。ディレクトリが無くなったプロジェクトが名前を持ち続けるのは、起動済みでボリュームがホストに残っているときだけ。記録に関わらず、その名前のボリュームがホストにあれば断る。そのとき init は残っているボリュームと、名前を空ける `docker volume rm` を示す。`sgw init --reuse-volumes` なら引き継ぐ（端末では確認する。端末以外では `--yes` を付ける）。そのときホストは初回の起動と同じく名前を記録する。新しい `.env` を書く `sgw init` には Docker の起動が要る。ボリュームについて docker が答えなければ init は何も書かない。ホストの鍵が Keychain にあるときは Keychain が答えることも要る。鍵を読めなければ別のプロジェクトの記録を確かめられないので、init は何も書かない（#811）。同じ名前を `config.yml` の `relay.project.name` にも書く。
既存のプロジェクトは名前を変えない: `init --force` は `.env` を残し、`update` は `.env` を書かない。
名前を変えるなら最初の起動の前に。ホストは sgw のファイルを最初に読んだときの名前を記録し（下）、後の変更はゲートウェイのボリュームの変更に見える。
変えるときは `.env` を消して `sgw init --force --name 名前` を実行する。新しい名前をそのディレクトリのものとして押さえる。
初回の起動で `.env` の名前を記録するのは、このホストの別のプロジェクトがその名前を持っておらず、かつ `sgw init` がこのディレクトリに押さえた名前でなければその名前のボリュームがホストに無いときだけ（#812）。
手で `.env` に書いた名前は、compose がボリュームを作った後は別のプロジェクトのものと見分けられないので断る。断ったときは何も記録せず、理由を示す。
動いているゲートウェイがマウントしている `gateway-data-` のボリュームと違う名前も記録しない。
別のプロジェクトのボリュームで既に動いているスタックは、`sgw down` で止めてから `.env` を直し、`sgw recreate` を実行する。
残した `.env` のまま `sgw init --reuse-volumes` を実行すると、そのボリュームを引き継いで名前を記録する（確認は上と同じ）。ボリュームが無ければ、名前をそのディレクトリのものとして押さえる。
`sgw verify` と `sgw check` は、ゲートウェイか dev のボリュームを別の compose プロジェクトが作っていれば警告する。
意図して共有したボリューム（compose.local.yml の `external: true`）も警告の対象になる。警告は 1 つにまとめる。
ディレクトリ名を変えた後は、ボリュームに古い compose プロジェクトが付いている。`sgw volumes adopt` で、それがこのプロジェクトのものだとこのホストに記録すると（ホストの署名付きの記録。dev からは届かない）、ラベルが変わるか別の compose プロジェクトのコンテナがマウントするまで警告しない。
このホストで起動済みのプロジェクトは記録された名前のまま: 新しい `.env` を書く `sgw init` も、導いた名前や `--name` ではなくその名前を書く。
`.env` に `DEVCONTAINER_ID` が無ければ、ボリュームを `gateway-data-` と名付ける代わりに compose が止まる。


## 自分の変更

それぞれ sgw のファイルの隣の、プロジェクトのファイルに置く。コミットする。

- **compose**（サービス、マウント、環境変数、ポート、ゲートウェイの設定も）: `compose.local.yml`。
  devcontainer.json の `dockerComposeFile` の最後にあるので、Compose が sgw のファイルの上に重ねる。
  マップのキーは置き換わり、リストは足される。`!override` はリストを置き換え、`!reset` はキーを消す
  （Compose 2.24 以降）。中身が無くてもファイルは残す。挙げたファイルが無いと Dev Containers が止まる
  （`sgw check` が知らせ、`sgw update --apply` が書く）。自分で足すサービスは dev と同じく `internal-net`
  に置く。`networks` の無いサービスは `default` ネットワークに入り、ゲートウェイを通らずに外へ出られる。

  ```yaml
  services:
    dev:
      environment:
        - EXAMPLE_SETTING=1
    sekimore-gw:
      ports: !override
        - "127.0.0.1:8090:8080"
  ```

- **言語の版**: Dockerfile の `ARG` は build arg なので、`compose.local.yml` で決める。

  ```yaml
  services:
    dev:
      build:
        args:
          PYTHON_VERSION: "3.12.8"
  ```

- **イメージ**（PHP、パッケージ、言語イメージ）: `Dockerfile` を `Dockerfile.local` にコピーし、`FROM` の行を
  `ARG SGW_BASE` と `FROM ${SGW_BASE}` に置き換える（docker-compose.yml がプロジェクトの版のベースを渡す）。
  `sgw-install-ai` の行は残す。そして選ぶ。

  ```yaml
  services:
    dev:
      build:
        dockerfile: Dockerfile.local
  ```

  sgw は `Dockerfile.local` を書かない。そこから写す言語イメージに新しいタグがあれば、`sgw update` が知らせる。
  変えるのはあなた。
- **devcontainer.json**（名前、拡張機能、設定）: `devcontainer.local.json` に同じキーで書く。`sgw update --apply`
  が雛形とこのファイルから devcontainer.json を書く。オブジェクトはキーごとに重ね、リストは足し、あなたの値が勝つ。
  コメントと末尾のカンマは使える。このファイルは dev から書けるワークスペースにあり、devcontainer.json はホストの
  VS Code が読む。そのため書けるのは次だけ:
  - `name`、`forwardPorts`（ポート番号。`"service:port"` は断る）、`portsAttributes`、`otherPortsAttributes`、
    `remoteEnv`
  - dev で動くコマンド: `onCreateCommand`、`updateContentCommand`、`postCreateCommand`、`postAttachCommand`
  - `customizations.vscode.extensions` と `customizations.vscode.settings`。ただし `dev.containers.*` と
    `remote.*`（ホストで読まれる）と、資格情報の 4 つの設定（#392）のうち Git の 2 つは除く（ドット区切りでも入れ子でも）

  それ以外とコンテナは sgw のもの: `features`（feature は権限やマウントを足せる）、`mounts`、`runArgs`、
  `containerEnv`、`containerUser` などは `compose.local.yml` か `Dockerfile.local` に書く。ホストの環境変数やパスを
  指す文字列（`${localEnv:…}`、`${env:…}`、`${localWorkspaceFolder}`）はどこにあっても断る。書いてあれば sgw が
  止まって示す。編集したら `sgw update` で devcontainer.json の変わり方を見て、`sgw update --apply`（書く前に確認する。
  端末がないと止まり、`--accept-local` で了承する）、そのあと Rebuild Container（devcontainer.json が古いままだと
  `sgw check` が知らせる）。

  ```jsonc
  {
    "name": "example | Dev",
    "customizations": { "vscode": { "extensions": ["rust-lang.rust-analyzer"] } }
  }
  ```

- **コンテナを作ったあとの手順**: `scripts/post-create.local.sh`。post-create.sh の最後に実行する
  （実行権があればそのインタプリタで、無ければ `sh` で）。

## 隔離を弱める設定

`compose.local.yml` はゲートウェイを含めて何でも変えられる。そのうち隔離を弱めるものは、`sgw recreate`、
`sgw restart`、`sgw update --apply` が動く前に示し、このホストで確認する:

- ゲートウェイ（`sekimore-gw`）と、dev 以外の sgw のサービス（`sekimore-github` など）: sgw のファイルと
  違う設定すべて（足したものも、外したものも）。ゲートウェイのポートをループバック（`127.0.0.1` か `::1`）で
  別のホストポートに出すもの（`127.0.0.1:8090:8080` など）は確認しない。ホストポートの範囲や、ホストポートを
  書かないものも同じ。`0.0.0.0`、LAN のアドレス、アドレスなし、またはコンテナ側のポート・プロトコル・mode を
  変えたものは確認する
- dev とほかのサービス:
  - プロジェクトのルートの外にあるホストのファイル（リンクは辿る）: bind、デバイス上のボリューム、
    `env_file`、`secrets` / `configs` のファイルや読み込むホストの環境変数、ビルドのコンテキスト・追加の
    コンテキスト・Dockerfile。プロジェクトの中への bind でも、リンクで外に出るものは sgw のファイルに
    あっても数える
  - プロジェクト自身のものでないボリューム: `name` や `external` があるもの、ドライバを使うもの（別の
    プロジェクトのゲートウェイのデータや Claude のログインなど）
  - ふつうの設定（イメージ、コマンド、エントリポイント、環境変数、ユーザー、作業ディレクトリ、ラベル、
    restart、healthcheck、`depends_on`、資源の上限など）以外のすべて: `privileged`、ケーパビリティ、
    デバイス、`gpus`、`pid`、`network_mode`、`security_opt`、DNS と `extra_hosts`、ポート、`logging`、
    `deploy`、`provider`（ホストでプログラムを動かす）、`use_api_socket`、`post_start` / `pre_stop`、
    `pull_policy`、Compose があとで足すキーも。外したものも数える。ビルドでは、コンテキスト・Dockerfile・args・
    target・ラベル・タグ・プラットフォーム以外
  - ネットワーク（エイリアスや固定アドレスも）
  - sgw のイメージの名前（`ghcr.io/amakata/` 以下）を付けた `image` やビルドのタグ: ここでビルドすると、
    ゲートウェイがそれから起動する
  - ゲートウェイのボリューム
- ネットワークの定義
- プロジェクトのファイルが入れるホストの環境変数（`${NAME}`、または `environment` やビルドの `args` に
  名前だけ書いたもの）のうち、sgw のファイルが使うもの以外: ホストにあれば `.env` より優先される。
  値は、どこに出ても `(hidden <tag>)` としてだけ示し、記録する
- 自分で足したサービスが `internal-net` だけにそのままつながり、上のどれも無いなら（データベースなど）、
  確認しない

比べる相手はプロジェクトのピンでの sgw のファイル（両方の `docker compose config`）なので、sgw のファイルを
編集しても同じに扱う。`recreate` と `restart` は、sgw がここに書いたときの sgw のファイル（この版か、この sgw が持つ 0.3 の
リリースのテンプレートのうち、今のピンでの sha がこのホストの記録と一致するもの）と比べるので、sgw が
その後に変えたところはプロジェクトの差にならない。その記録が無いとき（0.3.2 以降の sgw がこのホストで
書いていないプロジェクト、またはその後ピンが動いた）はこの版のファイルと比べ、そう表示する。`update --apply` は、
これから書くこの版のファイルと比べる。プロファイルはすべて読み、動いている各コンテナが作られたときのファイル
（devcontainer.json にファイルを足しての Rebuild Container など）も読む。ただし Dev Containers が
プロジェクトの外に書く overlay（`docker-compose.devcontainer.build-*` と `…containerFeatures-*`）は読まない。
足すものは devcontainer.json から来て、sgw はそれを自分が書いたものと比べる。パスは Rebuild のたびに変わる。sgw のファイルはプロジェクトの `.env` の変数を使わずに読む。`DEVCONTAINER_ID` だけは
使い、それもこのホストが最初に見た値にする: `.env` がゲートウェイに渡す変数（`SEKIMORE_AGENT_SOCK` など）は
違いとして一度確認する。1 設定 1 行で、消えるもの（`-`）を来るもの（`+`）の上に示す。制御文字は
`\u{1b}` のように示す:

```
Compose settings that weaken isolation, against sgw's own files (3f2a9c1b7d04):
  - sekimore-gw ports {"host_ip":"127.0.0.1","mode":"ingress","protocol":"tcp","published":"8080","target":8080}
  + sekimore-gw ports {"mode":"ingress","protocol":"tcp","published":"8080","target":8080}
Approve these settings for example? [y/N]
```

- 承認は、このホストだけが持つ鍵で署名する。鍵は初めて要るときに作り、どこにもマウントしない。承認は
  ゲートウェイのデータボリュームと監査ログ（承認した人、設定、ハッシュ）に残る。設定が変わったときだけ
  改めて確認する。鍵の置き場所:
  - macOS: ログインの Keychain（検索の並びではなく、毎回名前で指定する）。項目は `sekimore-gw-approvals` /
    `approvals-key`。`sgw unlock` がパスフレーズを読むのと同じ道具 `/usr/bin/security` で読み書きし、項目を
    使えるのはこの Apple 署名のバイナリだけにする（sgw を新しくビルドしても確認は出ない）。
    鍵は初めて要るときに Keychain に作る。`~/.config/sgw/approvals.key` は dev が置いたかもしれないので
    使わない。実行のたびに一度そう表示する。消してよい。この版より前に鍵のファイルでした承認は有効ではなく、
    もう一度確認する。Keychain が応えないとき（ロック中、尋ねられない SSH のセッション）はコマンドを止めて
    知らせる。代わりにファイルへ鍵を置くことはしない
  - Linux: `~/.config/sgw/approvals.key`（`$XDG_CONFIG_HOME` があれば `$XDG_CONFIG_HOME/sgw/`）、モード 0600
- ゲートウェイの DB の行で、このプロジェクトに対するこのホストの署名が無いものは承認ではない: dev はその DB に
  届き、ハッシュも計算できるが、署名は作れない
- 端末が無いときは止まり、手順を示す: 同じコマンドに `--approve <hash>`（16 進 24 桁かハッシュ全体。見出しの
  12 桁では足りない）。`sgw update --yes` は承認しない
- `sgw verify` は承認されていない設定で FAIL、承認済みの設定で WARN になる。動いているコンテナが、いまの
  compose のファイルから作られたものでないとき（別のファイルでの Rebuild Container など）も FAIL になる
- sgw のファイル以上のものが無ければ、何も示さず確認もしない
- sgw は承認を、sgw のファイルがゲートウェイに与えるデータボリュームを自分のコンテナで読む。動いている
  ゲートウェイからは読まず、動いているゲートウェイの `/data` がそのボリュームのときだけ読む。読めない承認は
  承認ではない

sgw はプロジェクトごとに自分が書いたものと、了承した `devcontainer.local.json` も（鍵で署名して、
macOS でも `~/.config/sgw/projects/` のファイルに）残す。`sgw update` は変化をそれと比べて示す（ディスクの devcontainer.json とではない）ので、dev の中で
互いに合うように書いたファイルも示して確認する。`sgw check` と `sgw recreate` は、このホストで了承したもの・
書いたものと違うとき、記録が無いとき（このホストの鍵の署名と合わないときも）に知らせる。別のホスト
（や別の clone）では、最初の `sgw update --apply` で一度確認する。

記録は保存するたびに番号を 1 つ進める（#818）。macOS では最新の番号をログインキーチェーンにも置く（項目
`sekimore-gw-records`、プロジェクトごとに 1 つ。記録の署名の先頭も置く）。Docker Desktop のファイル共有が
ホームを含まない間は、dev はこの項目に書けない。`/Users` を共有していると keychain のファイルを差し替えられる
（#814、下記）。番号が小さい記録（古い写しを戻したもの）、同じ番号の別の記録、Keychain では保存したことに
なっているのに無い記録は信用しない。`check`・`verify`・`recreate`・`init`・
`update --apply`・`plugin` の各コマンドは止まって、そう伝える。記録をやり直すには、ホストで実行する:

```
sgw record reset
```

それ以前のどの写しよりも大きい番号で空の記録を書くので、以後は古い写しはどれも信用しない。残すのは
プロジェクトの名前だけで、いまの記録が sgw がこのプロジェクトに署名したものの場合に限る。#818 より前の sgw に
戻した場合も同じことになる: その sgw は記録を確かめられず、番号なしで書き直すので、この sgw はそれを信用しない。
戻ってきたら `sgw record reset` を実行する。プロジェクトは
確かめ直す: `sgw update --apply`、記録にあったものは `sgw plugin install` と `sgw volumes adopt`。
Linux には番号が無い: 鍵が記録と同じ場所のファイルなので、記録を戻せるものは署名もできる。

`recreate` と `restart` は動いたあとにもう一度確かめ、動いているものがいまのファイルから作られたことも
確かめる（`up` が読む間にファイルを変えて戻したら、コマンドは失敗する）。ゲートウェイとサイドカーが
レジストリから来たイメージで動いていることも確かめる（このホストでビルドやタグ付けしたものなら失敗する）。
`sgw verify` も同じことを確かめる。動く前にも、sgw のサービスが使うタグがレジストリのものかを確かめる。
違えば pull し、それでも戻らなければ何もしない。docker はプロジェクトではなく `/` で
動かす。承認は sgw のゲートウェイのイメージを、レジストリのダイジェストで（`--pull never`）動かして読む。
このホストでビルドやタグ付けしたものは一度 pull し、そのままでは動かさない。

このホストの承認をすべて取り消すには鍵を消す。鍵が無ければどの行も承認ではなく、次の `recreate` で
また確認する。

```
security delete-generic-password -s sekimore-gw-approvals -a approvals-key   # macOS
rm -f ~/.config/sgw/approvals.key                                            # Linux
```

扱わないもの:

- 動いているコンテナの config hash に入らない最上位の設定（ネットワークやボリュームの定義）だけの変更は、
  `sgw verify` の作られ方の確認では見えず、次の `recreate` で見える
- ホスト側で消した承認は、dev が監査ログや DB の古い写しから戻せる（同じ設定への署名のままなので）
- sgw を通らない Rebuild Container で、`~/.config/sgw` を bind する devcontainer.json や compose の
  ファイルを使うと、Linux では dev に鍵が、どちらでも記録が渡る。sgw が書いたものと違う
  devcontainer.json は `sgw check` が知らせる

### dev は privileged で動く

dev は `privileged` で動く（Docker in Docker）。privileged のコンテナは Docker ホストの root なので、
compose のファイルに何が書いてあっても dev はホストのファイルに届く:

- Docker Desktop（macOS）: dev は Docker Desktop の VM の root。VM はデーモンと `/Users` の共有を持つ。
  dev はその共有をマウントでき（`mount -t virtiofs virtiofs0`）、ホーム全体（`~/.ssh`、`~/.config`、
  シェルの rc ファイルなど `/Users` の下のすべて）を読める。読むことは dev から試した（#800）。書くことは
  試していないが、できると見込まれる
- Docker Engine（Linux）: dev はホストの root。ホストのブロックデバイスが dev の中にあるので、ホストの
  ディスク上のどのファイルも読み書きできる。`~/.config/sgw/approvals.key`、記録、`/etc/sekimore` にある
  ストアの封をしたパスフレーズと、同じディスクにある systemd-creds のホスト鍵も。ホストがあとで動かすファイルを書けば、
  残り（運用者の ssh-agent、つまり署名鍵も）に届く。読めることは Linux の VM で試した（#873）

違いは root がどこにあるか。Mac では dev が root なのは Docker Desktop の VM の中で、届くのは File sharing に
並ぶものだけ。Linux では dev はホストそのものの root。だから Docker Engine では、ホスト側の守り（ストアの
パスフレーズ、承認、sgw の記録、署名鍵）は、ホストを攻撃しない dev に対してしか効かない。Linux のホストでは
信頼できる dev だけを動かす。直すのは #768。dev が privileged で
動くあいだ、`sgw check` と `sgw verify` がそこで警告する（止まったものも含めて dev のコンテナから読み、dev のコンテナが 1 つもないときだけ compose
から読む）。Docker Desktop では新しく何も言わない。

macOS で Keychain が守るもの: 承認の鍵はファイルではないので、dev は `/Users` の共有から読めず、承認や
記録に署名できない。

守らないもの:

- dev はホームに書ける。ホストがあとで動かすファイル（`~/.zshrc`、`PATH` 上のディレクトリ）はあなたとして
  動き、あなたとして動くものは確認なしに `security` で鍵を読める
- `~/.config/sgw/projects/` の記録はファイルのまま。dev は消すことも、sgw が署名した古いものに戻すこともできる。
  sgw はそうした記録を信用しない（Keychain の番号、#818）。dev は `sgw record reset` まで sgw を止められるが、
  古い記録を信用させることはできない。#818 より前の記録は、sgw が初めて保存し直すまでは信用する
- dev は `~/Library/Keychains` に書ける。鍵は暗号化されているが、keychain のファイルを消したり差し替えたり
  できる。以前の keychain ファイルを丸ごと戻すと、記録の番号も古くなる（#818）。開いている keychain の
  ファイルを差し替えたとき macOS がそれを読むかは試していない
- Linux では Keychain を使わない: 鍵は dev が読めるファイルなので、すでに敵対的な dev に対して承認は
  効かない

### Docker Desktop の File sharing を絞る

dev がマウントできるのは Docker Desktop が共有するもの（Settings → Resources → File sharing）。既定の一覧には
`/Users` があり、dev はホーム全体に届く（#814）。絞る:

1. `/Users` を外す（ホームそのものやその上のディレクトリの項目も）
2. プロジェクトのあるフォルダを足す（例: `~/src`）。その外のプロジェクトはワークスペースをマウントできない
3. `/private`、`/tmp`、`/var/folders` は残してよい: ホームではなく、dev コンテナのビルドは `$TMPDIR`（`/var/folders`）に Dockerfile を書く
4. Apply & restart

- 設定は Docker Desktop のもので、この Mac のすべてのコンテナに効く。sgw だけのものではない
- 共有したプロジェクトのフォルダには dev は届く。各プロジェクトの `.devcontainer` も
- 共有に残したものは dev が書ける: sgw は一覧のすべてのフォルダと、一覧によらず `/Volumes`、`/tmp`、
  `/var/folders` をそう扱い、そこにあるプログラムは動かさない
- 一覧がホームを含む・空・読めないあいだ、`sgw check` と `sgw verify` が警告する。一覧は Docker Desktop の設定ファイル
  （`~/Library/Group Containers/group.com.docker/settings-store.json`）から読む。このファイルはホームの中に
  あり dev が書き換えられるので、通ったことは目安で、証明ではない。一覧は Docker Desktop 自身で確かめる

### sgw はホームの外に置く

sgw がホストで確かめること（承認、承認済みの設定、Keychain、どの docker を動かすか）が成り立つのは、
sgw 自体、その設定と状態、シェルの起動ファイルが dev から届かないあいだだけ。Docker Desktop では
すべてが届かないわけではない（#800）。届かなくするのは File sharing を絞ること（[上](#docker-desktop-の-file-sharing-を絞る)、
#814）で、この節の残りは、ホームが共有されているあいだの被害を小さくするだけ:

| | dev から届かない | dev から届く |
|---|---|---|
| sgw | install.sh が入れる `/usr/local/bin/sgw`（root のもの） | `~/.local/bin` の `sgw`（0.3.2-beta.9 より前） |
| 鍵 | Keychain の項目（承認の鍵、ストアのパスフレーズ） | `~/.ssh`、`~/.config/sgw`（記録。Linux では鍵のファイルも） |
| シェルが動かすもの | | `~/.zshrc`、`~/.bashrc`、`~/.profile`、`PATH` 上のホームのディレクトリ |
| ログイン時にあなたとして動くもの | | `~/Library/LaunchAgents` |
| VS Code | `/Applications` のアプリ | `~/.vscode/extensions`、ユーザー設定（`~/Library/Application Support/Code/User/settings.json`） |

- install.sh は sudo で sgw を `/usr/local/bin` に入れる。`/usr/local/bin` があなたのもの（Intel Mac の
  Homebrew）なら `/opt/sgw/bin` に入れる。`curl -q`（dev が書ける `~/.curlrc` を読まない）で、README の
  とおりリリースを名指しして実行する。あなたが書けないディレクトリにある sgw なら、`sgw self-update` と
  `sgw update --apply` は sudo を求めない: install スクリプトを示して止まる。書ける場所のものはその場で置き換える
- `sgw check` と `sgw verify` は、動いている sgw かその上のディレクトリが、ホーム、Docker Desktop が共有する
  場所、あなたが書ける場所にあると警告する。`SGW_DOCKER` が指す docker が dev から書ける場所にあるときも
- シェルが読むホームのファイルは、どの `sgw` が動くかをまだ変えられる（`PATH`、alias、関数）。rc ファイルが
  書き換えられたら、root の sgw も Keychain の項目も守られない: あなたとして動くものは `/usr/bin/security` で
  確認なしに Keychain の項目を読める。大事なときは `/usr/local/bin/sgw` をパスで実行し、信用できない dev を
  動かしたあとは rc ファイルを確かめる
- sgw がホストで動かすプログラムはシステムのパスで動かし、`PATH` からは探さない（#799）: docker（#790）、
  `sgw open` の `/bin/bash` とシステムのツール、`sgw web` の `open` / `xdg-open`、`sgw verify` の `ssh-add` と
  `pgrep`。VS Code は macOS では `/Applications` のアプリ（`code` CLI はその中）、Linux では `/usr/bin/code`
  など。ホームの中のものは、ホストで `SEKIMORE_VSCODE_APP`（macOS）か `SEKIMORE_VSCODE_CODE`（Linux）で
  名指ししない限り動かさない
- sgw が動かさないもの: VS Code の Dev Containers 拡張は、自分で見つけた `docker` と `docker compose`
  （VS Code の `PATH`、または設定 `dev.containers.dockerPath`）で、あなたの `~/.docker` の設定のまま dev
  コンテナを作って起動する。CLI プラグイン（`~/.docker/cli-plugins`、`cliPluginsExtraDirs`）、資格情報ヘルパー、
  いまのコンテキスト。どれもホームの中にあって dev が書け、sgw の手は届かない。信頼できない dev が動いたあとは、
  次の Rebuild Container の前に `~/.docker/config.json`、`~/.docker/cli-plugins`、`PATH` 上のホームの
  ディレクトリを確かめる
- Linux では privileged の dev はホストの root: ホストに dev から届かないものはない

ゲートウェイの Web UI の「承認」タブは、これを閲覧のみで示す。プロジェクトごとに、sgw が最後に見た sgw の
ファイルとの差分、承認の記録（日時、記録した人、設定の行）、それがまだ compose にあるか、もう無いか、変わって
このホストでの承認待ちか。承認はホストの sgw でだけ行う。dev は Web UI に届き、Web UI が読む行も書けるので、
画面は「記録」と呼び、署名を確かめるのは sgw だけ。

## config.yml は申請

`config.yml` はワークスペースにあるので、dev が書けます。0.3.2-beta.9 から、ゲートウェイはこのファイルでは動きません。このホストで承認され、ゲートウェイのデータベース（データボリューム、compose の承認と同じ場所）に保存された設定で動きます (#793)。

- `sgw recreate`・`sgw restart`・`sgw update --apply` は、`config.yml` が変える内容をキーごとに表示して確認します:

  ```
  config.yml changes the configuration the gateway runs (55b4d15e74b1):
    + allow_domains: "b.example.com"
    ~ reload: "30m" -> "auto"
    ~ proxy.upstream_proxy_password: (hidden 2c1ffe3bf511) -> (hidden 6a9f1cfdaa92)
  Run this configuration for proj? [y/N]
  ```

  - 値を隠すのは、そのキー自体が秘密の場合だけです: `upstream_proxy_username`、`upstream_proxy_password`、`password`、`passwd`、`passphrase`、`secret`、`token`、`api_token`、および `_password` か `_secret` で終わるキー。ホストの鍵で作ったタグで表示します。`signing_key` や `token_ttl` などはそのまま表示します。
  - コメントや書き方だけの変更は確認しません。
  - 各キーはゲートウェイの 2 つの YAML 読み手それぞれの読み方で比べます。読み方が違う値（`on`）は、それぞれの読み方で表示します。
- 端末がない場合は実行せず、承認の方法を表示します。値はファイルの sha256 の先頭 24 桁です:

  ```bash
  sgw restart --approve-config <sha24>
  ```

- 記録されるのは、表示したときのファイルです。ホストの鍵による署名は、プロジェクト・版・本文に結び付きます。
  - ホストの記録には、最後に承認した版が残ります。
  - そのあとゲートウェイを再起動して反映します。`--sidecars` だけを指定した場合も再起動します。
- ゲートウェイの読み手のどちらかが拒否するファイルは承認できません。
- 初回起動では、ゲートウェイにまだ承認された設定がありません。
  - どのドメインも許可せず、リレーも動かしません。ログと Web UI にそう表示されます。
  - 起動後に `sgw restart` を実行すると、`config.yml` 全体を表示して一度だけ確認します。
  - 別のホストや、このホストの鍵で承認していないクローンでも同じです。
- このホストで承認していない設定のときに、端末がない場合や承認されなかった場合は、ゲートウェイがこのホストで承認されていない設定で動いていると表示し、終了コード 1 で終わります。
- 一度承認したあとは、壊れた `config.yml` や承認されなかった変更があっても `sgw restart` / `recreate` は止まりません。ゲートウェイは承認済みの設定のまま動き、sgw はそう表示します。`update --apply` は止まります。
- `sgw verify` は、ゲートウェイが動かしているもの（版と本文の sha256）を、このホストで承認した版と比べます。それ以外なら失敗します。
- 最新の設定をこのホストが承認していない場合は、全体をもう一度確認します。sgw 以外が書いた行や、古い承認済みの版を戻した場合がこれに当たります。
- sgw を通らない Rebuild Container では、変更した `config.yml` は反映されません。
  - ゲートウェイのデータボリュームを別の場所にマウントする `compose.local.yml` はデータベースを書けます。これは隔離を弱める compose の設定（上記）なので確認の対象になり、`sgw verify` も失敗します。防ぐのではなく、見つける仕組みです。
- `reload:` と `sgw gw reload-follow` / `reload-freeze` では、保存が反映されなくなりました。`config.yml` を保存しても何も反映されません。当面は残し、0.4 で削除します。
- `sgw verify`（項目 `config_approval`）:
  - このホストで承認された設定でゲートウェイが動いていなければ失敗します
  - `config.yml` に未承認の変更があるとき、または承認済みの版がまだ動いていないときは警告します
- `sgw check` は、動いている版と未承認の変更を表示してから、`config.yml` を申請として検査します。
- Web UI の承認タブには、動いている版、記録された版、`config.yml` が変える内容が表示されます（閲覧のみ）。
- 0.3.2-beta.9 より前のゲートウェイイメージは、これまでどおり `config.yml` を読みます。sgw はそのことを表示します。
- この方法で承認するのは `config.yml` だけです。`config/squid/` の Squid テンプレートは引き続きワークスペースから読みます。これは sgw 自身のファイル (#741) で、この承認の対象外です。

## 知っておくこと

- VS Code は `SSH_AUTH_SOCK` なしで起動する必要がある。`sgw open` がそうする。ふつうに開くと post-create が ERROR で止まる
- devcontainer.json は、Dev Containers 拡張がホストから dev に渡すもの（docker の資格情報ヘルパー＝ホストのレジストリのログイン、git の資格情報ヘルパー、VS Code の GitHub サインインによる git への応答）を止める。この 4 つの設定は残す。dev からヘルパーに届くと `sgw verify` が警告する
- gateway の Web UI はホストのループバックにだけ公開する（`127.0.0.1:8080:8080`）。認証なしで応答するため。ホスト側のポートを変えるときは `compose.local.yml` の `sekimore-gw` に `ports: !override ["127.0.0.1:8090:8080"]` と書いて `sgw recreate`。`sgw web` は公開しているポートを開く。ほかのアドレスに公開していると `sgw verify` が警告する（`"8080:8080"` はすべてのインタフェース、LAN からも届く）。dev からは従来どおり gateway のネットワーク越しに届く。Linux の Docker Engine 28.0 より前は、同じネットワークセグメントのマシンがループバックに公開したポートに届く。28.0 以降を使う
- 止められないもの: `BROWSER` と `code` コマンドは、ホストのブラウザで URL を開く。ホストのブラウザは gateway を通らない。ブラウザに表示されるので人の目には触れ、返事が dev に戻ることもない
- 秘密ストアは作り直すたびに施錠される。施錠中は関所が GitHub API を使えない。SSH の git は動く
- `config.yml` に上流を足したり変えたりしたら: `sgw restart`、そのあと `sgw refresh`
- `sgw restart` と `sgw recreate` はゲートウェイ、続けてサイドカーのサービスすべて（ゲートウェイのイメージで `restart:` のあるもの、またはサイドカーのソケットのボリュームを持つもの）に効く。コンテナを 1 つずつ示し、数秒後に動いていない・作り直されていない・再起動を繰り返しているものは標準エラーに出して終了コード 1。片側だけなら `--gateway` / `--sidecars`。対象の `allow` / `deny` やほかのリレーの設定の変更はゲートウェイが読むので、`sgw restart`（または `recreate`）。`sgw restart --sidecars` では反映されない。`--gateway` は止まっているサイドカー（`sekimore-github` も）を起動しない。起動は `sgw recreate --sidecars`
- コマンドサイドカー `<name>`（`relay.sidecars.<name>`）は compose のサービス `sekimore-<name>` として動かす。`sgw recreate` がゲートウェイと一緒に作り直す（サイドカーがメモリに持つものは消える）。0.3.0 では試験的な機能で、プロトコルは 0.3.x で変わることがあるので、ゲートウェイと一緒に更新する。詳しくは [docs/sidecar-protocol.md](sidecar-protocol.md#configuration)
- dev のコミットに署名するのはホストにある運用者の鍵だけ（`relay.signing_key`、ホストで `ssh-add`）。設定しなければ署名されない。dev が自分で鍵を生成することはない
- 案件が終わったら: `sgw revoke-project`
- ベースの Debian は `FROM` 行のタグで決まる（#507）。無印の `<version>` と `<version>-bookworm` は Debian 12、`<version>-trixie` は Debian 13。`sgw init --debian trixie` は `-trixie` を書く。既存のプロジェクトを移すなら `FROM` 行に接尾辞を手で付け、`sgw update --apply`（`SGW_BASE` にも同じ Debian を付ける）、Rebuild Container。二つの違いは [UPGRADING.ja.md](../UPGRADING.ja.md) の 0.3.0-alpha.5
- 関所の使い方はエージェントに自動で届く。`sgw-agent setup` が起動のたびに Claude Code の skill `~/.claude/skills/sgw-agent/SKILL.md` と `~/.codex/AGENTS.md` に置く。プロジェクトの `CLAUDE.md` / `AGENTS.md` に関所のことを書く必要はない。skill は毎起動で上書きされるので編集しない。他のエージェントツールには `sgw-agent guide` の出力を、そのツールが指示を読む場所に置く

## 最新への追従

`sgw.toml` にはプロジェクトの版（イメージのタグはすべてこれに従う。[versions.ja.md](versions.ja.md)）と、
sgw が書いたものの記録（sgw の各ファイルの sha と、devcontainer.json を作ったときの `devcontainer.local.json` の sha）がある。

```bash
sgw update            # 何が新しいか、どのファイルが変わるか、UPGRADING が何を求めるか。何も変更しない
sgw update --apply    # 更新する
```

`sgw update --apply` がすること:

1. ゲートウェイの `image:` タグとベースのタグを、プロジェクトの系列（`X.Y`、そのタグから読む）の
   最新リリースに上げる。動いている `sgw` がその版でなければ、先にその版の `sgw` を入れる。ベースは
   `FROM` の Debian を保つ（`-trixie` は `-trixie` のまま、無印は無印のまま）。新しい系列は案内だけで、移るのは
   UPGRADING を読んでから `sgw update --to X.Y`
2. sgw のファイルをこの版のもので書き直し、`compose.local.yml` が無ければ書く。プロジェクト自身のファイルは
   書かない。sgw のファイルを編集してあると、何も書かずに止まり、そのファイルと変更の移し先（上の一覧）を示す。
   `sgw update --migrate` が移すものを示し、`sgw update --migrate --apply` が移す（下）。手で移してもよく、
   そのあと `sgw update --apply --force`（上書きする）。タグや Debian だけの違いは編集とみなさない
3. 確認のうえ、ゲートウェイを作り直す
4. パスフレーズが保存されていれば解錠する
5. 運用者にしかできない作業を表示する: Rebuild Container、またぐ [UPGRADING.ja.md](../UPGRADING.ja.md) の節（`sgw update --notes --since <移る前の版>`）、コミット

### 編集を移す: `sgw update --migrate`

#741 より前に sgw のファイルを編集したプロジェクトで、一度だけ使う。compose のファイルはプロジェクトが受け取った雛形
（`sgw.toml` が記録する版。そのファイルに記録された sha がその版のものであるとき。sgw は 0.3 の各リリースの compose
ファイルを持っている）と比べ（タグと Debian は除く）、何がどこへ移るかと、書くファイルごとに 1 行の要約を示す。
`--apply` が無ければ何も書かない。

```bash
sgw update --migrate            # 何が移るか、ファイルごとに 1 行
sgw update --migrate --show     # それに加えて、ファイルの中身をすべて
sgw update --migrate --apply    # 書く。そのあと sgw update --apply、Rebuild Container、コミット
sgw update --migrate --take-mine services.sekimore-gw.ports   # あなたも sgw も変えたキー: あなたの値を残す
```

- compose: 足したもの・変えたものは `compose.local.yml` へ。足す以外の形で変えたリストはそこでまるごと置き換え
  （`!override`）、消したキーは改めて消す（`!reset`）。サービスの `environment`・`labels`・`annotations` は変数ごとに移し、
  `!override` や `!reset` にはしない（relay のファイルも dev のものに足している）。足した・変えた変数は書き、消した変数
  （キーごと消したときも）は示すだけで移さない（sgw のファイルとともに戻る。`compose.local.yml` では sgw のリストの 1 項目を
  消せない）。この版のファイルにもう無い sgw 自身の変数（`SEKIMORE_*`）は sgw のファイルとともに消える。サービスの
  `volumes` は、Compose が重ねるとおりターゲットごとにマウント単位で移す（#878）。足した・変えたマウントは普通の項目として書き
  （relay のファイルのものを消す `volumes: !override` にはしない）、消したマウントは示すだけで移さない（ボリュームとともに
  sgw のファイルで戻る）。すでにある
  `compose.local.yml` の変数はそのまま残し、そこにタグ（`!override`）付きで書かれていれば `--apply` は止まる。⚠ はゲートウェイ・ネットワーク・権限。受け取った雛形のあとで sgw が
  変えたものはあなたの変更ではないので移さない。あなたが sgw と同じに変えたものはこの版のものとして示す。あなたも sgw も変えたキーは、あなたの値を残す `compose.local.yml` の行と一緒に示し、そのファイルは移さない。`--take-mine <パス>`（示したとおりのパス。複数あれば繰り返す）でその行を書き、ファイルを移す。ゲートウェイのポートを、どちらもこのホストのループバックのまま変えたものは ⚠ を付けない（#785）。
  記録が合わないときはそのファイルを移さない
- `--apply` は先にあなたのファイルと、受け取った雛形に新しい `compose.local.yml` を重ねたもので `docker compose config`
  を実行し、設定が同じでなければ何も書かない（Dockerfile を移すときの dev の Dockerfile と、移さないと示したものは除く）。そのあとあなたの
  ファイルと、移し元の sgw のファイル（この版のものをプロジェクトのタグで。読み込めることを確かめてから）を書く。
  次の `sgw update --apply` の前に Rebuild しても、比べたものが作られる
- devcontainer.json: 足したもの・変えたものは `devcontainer.local.json` へ。削除と、そのファイルに書けない設定は示すだけで移さない
- `dockerComposeFile` に足した自分の compose ファイルは示すだけで移さない。`sgw update --apply --force` はそれを含まない
  devcontainer.json を書くので、そのサービスはスタックから消える。先に `compose.local.yml` へ移す
- Dockerfile: ファイル全体を `FROM ${SGW_BASE}` にして `Dockerfile.local` へ。`compose.local.yml` で選ぶ。`SGW_BASE` は
  この版の docker-compose.yml にあるので、そのファイルを移さないあいだ Dockerfile は待ち、ほかのファイルは移る。移せたら
  `--migrate` をもう一度実行する
- 読めないファイル、すでにある `Dockerfile.local`、`compose.local.yml` にタグ（`!override`）付きで書かれた
  `environment`・`labels`・`annotations`・`volumes` と、移すマウントと同じターゲットへのマウントは、すべてのファイルの `--apply` を止める。Compose がファイルを
  読むのに要る `.devcontainer/.env` が無いときも止まる
- post-create.sh: 末尾に足した手順は `post-create.local.sh` へ。ほかは示すだけ
- 見本と Squid のテンプレート: 示すだけ。変更の置き場所も示す

0.2.52 より前のプロジェクトには `.devcontainer/sgw/`（mise の層）と、それを include する `mise.toml` がある。
`sgw update --apply` がそのディレクトリと行を消し、自分のタスクは残す。
