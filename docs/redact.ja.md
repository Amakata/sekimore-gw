# 組み込みサイドカーの応答で秘密をマスクする

*[English](redact.md)*

ページや課題にはパスワード・トークン・鍵が書かれていることが多い。`redact` を有効にすると、
組み込みサイドカー（Confluence、Jira、Redmine）が返すものを、エージェントが読む前にゲートウェイがマスクする。
対象はどの形式の本文（`--storage` も）、コメント、一覧の行、メッセージ、エラー（#715）。
ゲートウェイで行うので、サイドカーは飛ばせない。**設定しなければ無効**（0.3.x と同じ）。

## 有効にする

```yaml
relay:
  redact: secrets                 # すべての組み込み
  sidecars:
    wiki:
      builtin: confluence
      redact: off                 # これだけ無効
```

- `secrets` か `off`、または `mode` と独自ルールの map（後述）。
- サイドカーの `mode` が `relay.redact` より優先。どちらにも `mode` が無ければ、節を書いただけで `secrets`。

## マスクされるもの

マスクした値は `[masked secret: see it in the service]` になる。件数は応答のメッセージに出る。

ルールの一覧は [redact.md](redact.md#what-is-masked) を参照。名前で判定するもの（`key-value`、`table`、`field`）は、
password・token・api key などと、認証情報・認証キー・パスワード・暗証・鍵・シークレット・トークン・
アクセスキー・クライアントID・アカウント情報・ログイン情報・接続情報。

tokens・pass・client id・クライアントID は弱い名前で、資格情報らしい値（数字・日付・ただの名前でないもの）だけを隠す。

値は名前の後の最初の語（引用符があればその中）。マークアップは飛ばす（`<strong>Password:</strong> X`、`Password: <code>X</code>`）。名前で行が終わるときは次の行を見る。

名前で判定するときにマスクしない値: 日本語を含む、文になっている、4 文字未満、`<password>` `${TOKEN}` `****` のようなプレースホルダ、値を読むコード（`getToken()`、`process.env.PASSWORD`、`os.environ['API_KEY']`）。

## 独自ルール

```yaml
relay:
  redact:
    rules:
      - name: internal host
        pattern: "\\b[a-z0-9-]+\\.corp\\.example\\b"
      - name: employee id
        pattern: "\\bE([0-9]{6})\\b"    # キャプチャグループがあればそこだけ
    keys: [社員番号, 内線]              # 秘密を表す名前を追加
    allow: ["dummy-.*"]                # マスクしない値（値全体が一致）
  sidecars:
    wiki:
      redact: { mode: secrets, rules: [...] }   # relay.redact に追加
```

- パターンは Rust の `regex` クレート。照合はテキスト長に線形で、バックトラックしない。先読み・後読み・後方参照は使えない。
- 設定の読み込み時に検査する。不正なもの、1000 文字超、コンパイル後 1 MiB 超、空文字に一致するものは理由つきで拒否。
- ルール名は設定。エージェントには見えない。

## 確かめる

```
sgw check                              # 組み込みごとのモードと独自ルール
sgw redact-test page.txt               # テキストがどうなるか（relay.redact）。どこにも送らない
sgw redact-test --sidecar wiki page.txt
```

`redact-test` はモードに関わらず、マスク後のテキストを stdout に、ルールごとの件数を stderr に出す。

## 書き戻し

プレースホルダを含む引数は、モードに関わらず拒否する。マスクした値で本物を上書きしないため。
コメントなら、その部分を外す。本文全体（ページ、説明）はエージェントには書けない。人がサービスで直接変更する。

## 監査

- `secrets_masked`: サイドカー、コマンド、ターゲット、件数、ルールごとの件数。値は記録しない。
- `masked_value_refused`: プレースホルダを含んでいた引数。

## 制限

- 長いページ（Confluence の `page show`、全形式）は、全体をマスクしてから指定の部分を切り出す（#727）。切れ目をまたぐ秘密も両方の部分で隠れる。オフセット（`--offset`、`--outline`、`size`）はマスク後の文字数で数える。Jira の `issue show` の分割は未対応。
- テキストファイルは text で返っても base64 で返ってもマスクする。テキストでないファイルと、UTF-8 でないテキストファイルはマスクしない。`size` はサービス上のファイルの大きさのまま。
- セルに段落を持つ表は、Confluence のテキストでは行が失われる。名前の隣の値は隠せるが、列としての秘密は隠せない。`--storage` は表のまま列でマスクする。
- テキストは書かれたとおりに照合する。全角の名前（`ＰＡＳＳＷＯＲＤ`）、見えない文字で分けた名前、エスケープ（`&#x70;assword`）、エンコードした値（Base64 など）は認識しない。
- 調べるのにサイズ相応以上の手間がかかるテキストは、全体をプレースホルダにする。
- マスクは推定。ページに秘密を置かないことの代わりにはならない。
