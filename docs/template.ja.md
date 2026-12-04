# プロジェクトの雛形

*[English](template.md)*

`sgw init --devcontainer` が書くファイル。`sekimore-gw` の内側に `sgw-devcontainer-base` で作る dev コンテナ。
実体は [relay/templates/devcontainer/](../relay/templates/devcontainer/) にあり、これは読むための写し。
`sgw` が同じファイルをそのまま持っている。手でコピーしない。

## ファイル

```
<あなたのプロジェクト>/
├── sgw.toml                        # プロジェクトの版（[sekimore] version）と、sgw が書いた各ファイルの記録（docs/versions.ja.md）
└── .devcontainer/
    ├── devcontainer.json           # VS Code が dev に渡すホストの資格情報も止める（#392）
    ├── docker-compose.yml          # dev と sekimore-gw の 2 サービス
    ├── docker-compose.relay.yml    # sekimore-relay 用の overlay（agent ソケットのマウント、鍵のボリューム）
    ├── Dockerfile                  # FROM sgw-devcontainer-base に、sgw-install-ai（Claude Code・Codex・skills）と /opt/mise に読み取り専用で入れる言語の版
    ├── .env.sample                 # sgw init が .env に写す
    ├── .gitignore
    ├── config/
    │   ├── config.sample.yml       # 全キーと既定値の見本。sgw update が最新に保つ
    │   ├── config.yml              # あなたのもの。sgw init が見本から写し、update は書かない
    │   └── squid/
    │       └── squid.conf.template
    ├── scripts/
    │   └── post-create.sh          # zsh rc.d を展開し、agent 転送を検出する（ERROR で止まる）
    └── zsh-config/
        └── rc.d/                   # プロジェクト自身の zsh 設定
```

## 知っておくこと

- VS Code は `SSH_AUTH_SOCK` なしで起動する必要がある。`sgw open` がそうする。ふつうに開くと post-create が ERROR で止まる
- devcontainer.json は、Dev Containers 拡張がホストから dev に渡すもの（docker の資格情報ヘルパー＝ホストのレジストリのログイン、git の資格情報ヘルパー、VS Code の GitHub サインインによる git への応答）を止める。この 4 つの設定は残す。dev からヘルパーに届くと `sgw verify` が警告する
- gateway の Web UI はホストのループバックにだけ公開する（`127.0.0.1:8080:8080`）。認証なしで応答するため。ホスト側のポートを変えるときは `"127.0.0.1:8090:8080"` にして `sgw recreate`。`sgw web` は公開しているポートを開く。ほかのアドレスに公開していると `sgw verify` が警告する（`"8080:8080"` はすべてのインタフェース、LAN からも届く）。dev からは従来どおり gateway のネットワーク越しに届く。Linux の Docker Engine 28.0 より前は、同じネットワークセグメントのマシンがループバックに公開したポートに届く。28.0 以降を使う
- 止められないもの: `BROWSER` と `code` コマンドは、ホストのブラウザで URL を開く。ホストのブラウザは gateway を通らない。ブラウザに表示されるので人の目には触れ、返事が dev に戻ることもない
- 秘密ストアは作り直すたびに施錠される。施錠中は関所が GitHub API を使えない。SSH の git は動く
- `config.yml` に上流を足したり変えたりしたら: `sgw restart`、そのあと `sgw refresh`
- `sgw restart` と `sgw recreate` はゲートウェイ、続けてサイドカーのサービスすべて（ゲートウェイのイメージで `restart:` のあるもの、またはサイドカーのソケットのボリュームを持つもの）に効く。コンテナを 1 つずつ示し、数秒後に動いていない・作り直されていない・再起動を繰り返しているものは標準エラーに出して終了コード 1。片側だけなら `--gateway` / `--sidecars`。対象の `allow` / `deny` やほかのリレーの設定の変更はゲートウェイが読むので、`sgw restart`（または `recreate`）。`sgw restart --sidecars` では反映されない。`--gateway` は止まっているサイドカー（`sekimore-github` も）を起動しない。起動は `sgw recreate --sidecars`
- コマンドサイドカー `<name>`（`relay.sidecars.<name>`）は compose のサービス `sekimore-<name>` として動かす。`sgw recreate` がゲートウェイと一緒に作り直す（サイドカーがメモリに持つものは消える）。0.3.0 では試験的な機能で、プロトコルは 0.3.x で変わることがあるので、ゲートウェイと一緒に更新する。詳しくは [docs/sidecar-protocol.md](sidecar-protocol.md#configuration)
- 署名鍵の GitHub での題名は `sekimore-agent-signing: <project> / <name> <email>`。`.env` の `SEKIMORE_SIGNING_KEY_COMMENT` で変えられる
- 案件が終わったら: `sgw revoke-project`
- ベースの Debian は `FROM` 行のタグで決まる（#507）。無印の `<version>` と `<version>-bookworm` は Debian 12、`<version>-trixie` は Debian 13。`sgw init --debian trixie` は `-trixie` を書く。既存のプロジェクトを移すなら接尾辞を手で付けて Rebuild Container。二つの違いは [UPGRADING.ja.md](../UPGRADING.ja.md) の 0.3.0-alpha.5
- 関所の使い方はエージェントに自動で届く。`sgw-agent setup` が起動のたびに Claude Code の skill `~/.claude/skills/sgw-agent/SKILL.md` と `~/.codex/AGENTS.md` に置く。プロジェクトの `CLAUDE.md` / `AGENTS.md` に関所のことを書く必要はない。skill は毎起動で上書きされるので編集しない。他のエージェントツールには `sgw-agent guide` の出力を、そのツールが指示を読む場所に置く

## 最新への追従

`sgw init` が書いたものはすべてあなたのもので、編集してよい。`sgw.toml` にはプロジェクトの版（イメージの
タグはすべてこれに従う。[versions.ja.md](versions.ja.md)）と、sgw が書いたものの記録（各ファイルの sha）がある。
`sgw update` は記録で「あなたが編集したファイル」と「新しい版が変えるファイル」を見分ける。
sha はベースのタグの Debian の接尾辞を除いたファイルのものなので、Debian を選ぶことは編集とみなされない。

```bash
sgw update            # 何が新しいか、どのファイルが変わるか、UPGRADING が何を求めるか。何も変更しない
sgw update --apply    # 更新する
```

`sgw update --apply` がすること:

1. ゲートウェイの `image:` タグと `FROM` タグを、プロジェクトの系列（`X.Y`、そのタグから読む）の
   最新リリースに上げる。動いている `sgw` がその版でなければ、先にその版の `sgw` を入れる。`FROM` タグは
   Debian を保つ（`-trixie` は `-trixie` のまま、無印は無印のまま）。新しい系列は案内だけで、移るのは
   UPGRADING を読んでから `sgw update --to X.Y`
2. sgw が書いたままの雛形ファイルをこの版が変えるなら上書きする。あなたが編集したものは触らない。
   両方なら、この版のファイルを `<file>.sgw-new` として隣に書く（取り込んだら消す。`--force` で上書き）
3. 確認のうえ、ゲートウェイを作り直す
4. パスフレーズが保存されていれば解錠する
5. 運用者にしかできない作業を表示する: Rebuild Container、またぐ [UPGRADING.ja.md](../UPGRADING.ja.md) の節（`sgw update --notes --since <移る前の版>`）、コミット

0.2.52 より前のプロジェクトには `.devcontainer/sgw/`（mise の層）と、それを include する `mise.toml` がある。
`sgw update --apply` がそのディレクトリと行を消し、自分のタスクは残す。
