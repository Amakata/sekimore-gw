# プロジェクトの版は 1 つ

*[English](versions.md)*

プロジェクトは sekimore の 1 つの版で動く。ゲートウェイ、サイドカー、base イメージ、更新に使う
`sgw` はすべてその版（#740）。版は `sgw.toml` の 1 行にあり、`.devcontainer/` のタグはそこから書く。

## 置き場所

```toml
template = "0.3.3"        # sgw の記録: [files] がどの版の雛形か

[sekimore]
version = "0.3.3"         # プロジェクトの版

[plugins]                 # `sgw plugin`（#743）のために空けてある: 名前 = "版"

[files]
".devcontainer/Dockerfile" = "<sha256>"
```

従うもの:

| ファイル | タグ |
|---|---|
| `docker-compose.yml` | `ghcr.io/amakata/sekimore-gw:<版>` |
| `docker-compose.relay.yml` | サイドカー。同じイメージとタグ |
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

または `[sekimore] version` を書き換えて `sgw update --apply`。ファイルはそこに書いた版に合わせる
（`--to <版>` と同じ）。動いている `sgw` がその版でなければ、先にその版の `sgw` を入れる。

- 動いている `sgw` より古い版には合わせない: 通常の更新ですべてを上げる。下げるのは `--to <版>`
- 系列を下げるのは `--to` と同じく断る（#630）
- ゲートウェイと base は常に同じ版

## ずれ

`[sekimore] version` と違う版を固定しているファイル:

- `sgw check`・`sgw recreate`: 標準エラーに 1 行ずつ出して続ける
- `sgw verify`: 失敗の項目
- `sgw update`: 最初にそう言い、`--apply` でファイルをその版に合わせる

```
docker-compose.relay.yml が 0.3.1 に固定し、sgw.toml の [sekimore] version 0.3.3 と違う: sgw update --apply を実行してください
```

版のあるプロジェクトでは、#645 の行（サイドカーとゲートウェイ）の代わりにこれを出す。

## 以前のプロジェクト

`sgw.toml` に最上位の `version` があり `[sekimore]` が無いもの:

- これまでどおり動く: `check`・`recreate`・`verify` に新しい行は出ない
- `sgw update` が `sgw.toml: [sekimore] version にプロジェクトの版を記録する …` を出し、
  `sgw update --apply` が書く。`sgw.toml` をコミットする
- 以前の `sgw` は `[sekimore] version` を自分の `version` として読む

## この先

- #741: sgw のファイルは雛形・この版・Debian だけから書くので、`sgw update` は `.sgw-new` なしで上書きできる
- #743: `sgw plugin install <名前>@<版>` が `[plugins]` に書き、プラグインの compose ファイルはそこから書く
- #744: ホストの `sgw` が `[sekimore] version` を読み、その版の `sgw` を動かす
