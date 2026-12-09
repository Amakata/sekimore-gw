# プロジェクトの版は 1 つ

*[English](versions.md)*

プロジェクトは sekimore の 1 つの版で動く。ゲートウェイ、サイドカー、base イメージ、更新に使う
`sgw` はすべてその版（#740）。版は `sgw.toml` の 1 行にあり、`.devcontainer/` のタグはそこから書く。

## 置き場所

```toml
template = "0.3.3"        # sgw の記録: [files] がどの版の雛形か

[sekimore]
version = "0.3.3"         # プロジェクトの版

[plugins]                 # `sgw plugin`（#743）: インスタンス = "プラグイン@版"
"jira" = "jira@gateway"   # ゲートウェイに組み込みのプラグイン: 版はゲートウェイのもの

[files]
".devcontainer/Dockerfile" = "<sha256>"   # sgw の各ファイル（#741: sgw が書き直す）

[local]                   # #741: devcontainer.json を作ったときの devcontainer.local.json
".devcontainer/devcontainer.local.json" = "<sha256>"   # 無ければ "none"
```

従うもの:

| ファイル | タグ |
|---|---|
| `docker-compose.yml` | `ghcr.io/amakata/sekimore-gw:<版>` |
| `docker-compose.relay.yml` | サイドカー。同じイメージとタグ |
| `docker-compose.plugins.yml` | ゲートウェイに組み込みのプラグイン（#743）。同じイメージとタグ |
| `Dockerfile` | `FROM ghcr.io/amakata/sgw-devcontainer-base:<版>[-<debian>]` |

- Debian はプロジェクトのまま: `FROM` タグの接尾辞（#507）
- 言語イメージ（`sgw-lang-*`）は別の版（#378）

## ファイルへの書き方

`sgw update --apply` と `sgw init` が、タグをそのままファイルに書く。

使わないもの: `.env` からの `${SEKIMORE_VERSION}`。

- Dev Containers と素の `docker compose` が読むのは `.devcontainer/.env` だけ。人ごとの値で git に
  入らないので、clone した直後は版が無い
- `FROM` には `ARG` と `build.args` が要り、Debian の接尾辞にもう 1 つ変数が要る
- `sgw verify`・`sgw update`・古い `sgw` は、書かれたタグを読む

`sgw recreate` でも書かない。コミットするファイルを書き換えない。

## 変え方

```bash
sgw update --apply              # プロジェクトの系列の最新リリース
sgw update --apply --to 0.3.3   # その版
```

または `[sekimore] version` を書き換えて `sgw update --apply`（その行にコメントを付けない。古い `sgw` は
行をそのまま読む）。同じ系列でそれより古いファイルは、その版に合わせる（`--to <版>` と同じ）。動いている
`sgw` がその版でなければ、先にその版の `sgw` を入れる。

勝手に下げたり系列を変えたりはしない。次のときは止めて `--to` を求める:

- `[sekimore] version` より新しい版を固定しているファイルがある（ファイルとタグを示す）
- `[sekimore] version` の系列がファイルと違う（UPGRADING へのリンク付き）
- base の系列がゲートウェイより新しい

動いている `sgw` より古い版には合わせない: そう言って、すべてを上げる。

ゲートウェイと base は常に同じ版。古い系列の base は、これまでどおりゲートウェイと一緒に上がる。

## ずれ

`[sekimore] version` と違う版を固定しているファイル:

- `sgw check`・`sgw recreate`: 標準エラーに 1 行ずつ出して続ける
- `sgw verify`: 失敗の項目
- `sgw update`: 最初にそう言い、`--apply` でファイルをその版に合わせるか、止める（上記）
- 版の行が `X.Y.Z` でないときも、どれもそう出す

```
docker-compose.relay.yml が 0.3.1 に固定し、sgw.toml の [sekimore] version 0.3.3 と違う: sgw update --apply を実行してください
```

版のあるプロジェクトでは、#645 の行（サイドカーとゲートウェイ）の代わりにこれを出す。

## 以前のプロジェクト

`sgw.toml` に最上位の `version` があり `[sekimore]` が無いもの:

- これまでどおり動く: `check`・`recreate`・`verify` に新しい行は出ない
- `sgw update` が `sgw.toml: [sekimore] version にプロジェクトの版を記録する …` を出し、
  `sgw update --apply` が書く。`sgw.toml` をコミットする
- 以前の `sgw` は `[sekimore] version` を自分の `version` として読む。`sgw.toml` を書くと
  `[sekimore]` と `[plugins]` は消える

## この先

- #743: 版を持つプラグイン（`sgw plugin install <名前>@<版>`、それぞれのイメージ）。今の `sgw plugin install` はゲートウェイに組み込みのものを、ゲートウェイの版で入れる
- #744: ホストの `sgw` が `[sekimore] version` を読み、その版の `sgw` を動かす
