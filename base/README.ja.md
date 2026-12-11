# sgw-devcontainer-base

*[English](README.md)*

dev コンテナの元になるイメージ。使い方は[最上位の README](../README.ja.md) にある。
このページは、イメージに何が入っているかと、base 自体を変えるならどこを触るか。

- `ghcr.io/amakata/sgw-devcontainer-base`。ゲートウェイと同じ版番号、同じタグ
- `linux/amd64`, `linux/arm64`
- Debian 12 と Debian 13（#507）。タグで選ぶ:

| タグ | Debian |
|---|---|
| `<version>` | 12（bookworm）。0.3 系でも 0.2 系と同じ |
| `<version>-bookworm` | 12。`<version>` と同じイメージ |
| `<version>-trixie` | 13 |

プロジェクトは `FROM` のタグが示す Debian の上にあり、`sgw update` はそれを保つ。二つの違いは
[UPGRADING.ja.md](../UPGRADING.ja.md) の 0.3.0-alpha.5 にある。

## プロジェクトの Dockerfile

```dockerfile
# 版を書く。latest ではなく: sgw update --apply が上げる
FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.2-beta.14

# プロジェクト固有の追加だけ。例: 言語を /opt/mise に読み取り専用で入れる
```

言語のバージョンをプリインストールする例は、雛形の [Dockerfile](../relay/templates/devcontainer/.devcontainer/Dockerfile) にある。説明は [docs/languages.ja.md](../docs/languages.ja.md)。

## イメージの中身

| | |
|---|---|
| ベース | `mcr.microsoft.com/devcontainers/base:bookworm`。`-trixie` は `:trixie`（`vscode`、uid 1000） |
| シェル | zsh、oh-my-zsh、`fzf`, `jq`, `vim`, `nano`, `curl`, `wget`, `unzip`, `rsync`, `pv`, `gnupg`, `sudo` |
| ネットワーク | `iptables`, `iproute2`, `iputils-ping`, `dnsutils`（Debian 13 では `bind9-dnsutils`。`dig`、`nslookup` は同じ） |
| Git | `git-delta` |
| DB ヘッダ | `libpq-dev`, `default-libmysqlclient-dev` |
| 言語 | `mise`。言語のバージョンは含まない |
| AI | `sgw-install-ai` と、Codex が動く node だけ。Claude Code・Codex・Anthropic の skills は再配布できないので入れない。雛形の Dockerfile が `sgw-install-ai` を実行し、イメージのビルド時にダウンロードする |
| クラウド | AWS CLI v2、Docker CE（buildx、compose） |
| ゲートウェイ | `ghcr.io/amakata/sekimore-gw:0.3.2-beta.14` から取り込む 4 つ。下の表 |
| zsh の既定設定 | `/etc/skel/zsh-rc.d/`。post-create が `~/.config/zsh/rc.d/` に複製する |

ゲートウェイのイメージから:

| ツール | 役割 |
|---|---|
| `sgw-agent` | AI のコマンド。関所経由の git と GitHub API。起動のたびに `sgw-agent setup` が走る: コンテナをゲートウェイに向け、proxy の環境を取り、使い捨て鍵を作ってプロジェクトのトークンを得て、`~/.ssh/config` と known_hosts を書き、コミット署名を設定し、使い方のガイドを `~/.claude/skills/sgw-agent/SKILL.md` と `~/.codex/AGENTS.md` に置く（`SEKIMORE_AGENT_INSTRUCTIONS=none\|claude\|codex` で絞れる）。`sgw-agent guide` は同じガイドを出す |
| `sekimore-relay` | 関所そのもの。`sgw-agent setup` がゲートウェイと話すのに使う |
| `sekimore` | `sgw-agent` の旧名。別名として残す。外すときは UPGRADING.ja.md で予告する |
| `sgw-post-start` | `postStartCommand` が実行するもの: setup、`sgw-install-ai` が置いた skills の `~/.claude/skills/` への複製、内側の Docker デーモン、プロジェクトの post-create.sh |

入れていないもの:

- GitHub CLI: dev にトークンがあると、関所の権限を素通りして GitHub を操作できる
- Claude Code・Codex・Anthropic の skills: あなたのイメージに `sgw-install-ai` が入れる（#405）
- プロジェクト固有のもの: 言語のバージョン、ビルド依存、`config.yml`

## どこを変えると何が変わるか

| 変えたいもの | 触る場所 |
|---|---|
| apt パッケージ | [Dockerfile](Dockerfile) の `Base apt packages` ブロック |
| git-delta、AWS CLI、Docker CE | [Dockerfile](Dockerfile) のその名前の節 |
| Claude Code・Codex・skills の入れ方 | [scripts/sgw-install-ai](scripts/sgw-install-ai) |
| すべての zsh が最初に読むもの | [zsh-config/rc.d/](zsh-config/rc.d/) |
| Claude Code の managed settings | [managed-settings.json](managed-settings.json) |
| `sekimore` ラッパー、`docker-init.sh`、Docker のインストール | [scripts/](scripts/) |
| 関所のツールをどのゲートウェイから取るか | `ARG SEKIMORE_GW_IMAGE`。リリースが合わせる |
| どの Debian か | `ARG DEBIAN`（`bookworm`、`trixie`）。リリースは両方を作る。二つで違う行にはそう書いてある |

手元でビルドして確かめる:

```sh
docker build -t sgw-devcontainer-base:dev base
base/tests/test_image.sh sgw-devcontainer-base:dev
# Debian 13
docker build -t sgw-devcontainer-base:dev-trixie --build-arg DEBIAN=trixie base
SGW_DEBIAN=trixie base/tests/test_image.sh sgw-devcontainer-base:dev-trixie
```

## リンク

- [docs/template.ja.md](../docs/template.ja.md) — `sgw init` が書く雛形
- [UPGRADING.ja.md](../UPGRADING.ja.md) — 版を上げるときの作業
- [CHANGELOG.ja.md](../CHANGELOG.ja.md) — ゲートウェイ、relay、base、sgw で 1 つ。[base/CHANGELOG.ja.md](CHANGELOG.ja.md) は base 独自の最後の版 0.2.43 までの履歴（ゲートウェイの 0.2.44 と 0.2.45 に base の版は無い）
- [RELEASING.md](../RELEASING.md)
