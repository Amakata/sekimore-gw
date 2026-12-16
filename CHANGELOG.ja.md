# sekimore-gw 変更履歴

*[English](CHANGELOG.md)*

gateway のイメージ、その中の relay、dev コンテナの base イメージ、`sgw` バイナリは 1 つの版番号で出す。
だから変更履歴も 1 つ。各版に、4 つのどれで何が変わったかを書く。

**Security** / **Fix** / **Enhancement** に分け、重いものから並べる。
各行は何が変わったかと、変えた PR だけを書く。理由は PR にある。

base イメージは 0.2.45 まで独立したリポジトリで、版番号も別だった。その時期の履歴は
[base/CHANGELOG.ja.md](base/CHANGELOG.ja.md) にある。

## 0.3.6（2026-12-16）

0.3 系列のパッチリリース。上げるときに変えるものはない: `sgw update --apply`。Redmine サイドカーが作業時間の読み書きと、HTTP Basic 認証の裏にあるサイトに対応する。`sgw update --apply` は `sgw.toml` のプラグインを入れるか尋ねる。新しいオプションは UPGRADING（0.3.6）を参照。

### Fix

- Redmine: date-time の絞り込みを断る古い Redmine には `updated_on` / `created_on` を日単位で尋ね、Redmine が無視した絞り込みは、絞られていない答えを返さず断る (#907)
- `sgw update --apply` の承認が二度に分かれなくなった: `sgw.toml` のプラグインをここで入れるか尋ね、`sgw restart` と `sgw verify` が同じ集合を承認する (#909)

### Enhancement

- 組み込みサイドカーに `credentials.basic_username` / `basic_password`: HTTP Basic 認証を求めるプロキシの裏のサービス用。Jira と Confluence は受け付けない (#904)
- Redmine の `time list` / `show` / `summary`（権限 `time_read`）と `time log` / `update`（権限 `time_log`）。`meta --kind activity` で作業分類を一覧 (#906)

## 0.3.5（2026-12-16）

0.3 系列のパッチリリース。新しいホストで `sgw update --apply` が承認を記録するようになり、初回起動から承認した設定で動く。端末なしで `sgw update --apply` を実行するスクリプトは exit 1 になることがある: UPGRADING の 0.3.5 を参照。

### Fix

- 新しいホストの `sgw update --apply` が gateway のデータ volume を作り、compose と `config.yml` の承認を記録する。初回起動からそれが動き、`sgw restart` は何も聞き直さない。途中で止まった実行は何も記録しない (#900)
- ファイルが最新でも、データ volume がないとき、または `config.yml` が承認されたことのないものを求めるとき、`sgw update --apply` は承認の確認を行う。端末なしで `--approve` もないときは exit 1 (#900)
- `sgw update` は、このホストがまだ設定を承認していないことを言い、`--apply` は記録先が他のプロジェクトの volume だったとき exit 1 になる (#900)

## 0.3.4（2026-12-15）

0.3 系列のパッチリリース。上げるときに変えるものはない: `sgw update --apply`。一部の人だけが使うサイドカーに `optional: true` を書けるようになった。

### Enhancement

- `relay.sidecars.<name>.optional: true`: そのサイドカーの資格情報がない人は、`sgw login` で飛ばせて（GitHub は使える）、`sgw check` は警告だけで exit 0、呼び出しは「未設定」と断られる (#895)
- `project list --archived` / `--include-archived` と `project archive` / `unarchive`: アーカイブしたボードの項目を一覧し、出し入れできる (#891)

## 0.3.3（2026-12-15）

0.3 系列のパッチリリース。上げるときに変えるものはない: `sgw update --apply`。0.2.x のプロジェクトを 0.3 へ移すときは、`--migrate` に 0.3.3 の `sgw` を使う。

### Fix

- `sgw update --migrate` が 0.2 のプロジェクトを、渡された 0.2 の雛形に照らして読む。自分の変更は `compose.local.yml` に移り、すべてが「sgw のものかもしれない」と並ぶことはなくなった (#889)

## 0.3.2（2026-12-14）

0.3.1 と 0.2.x 以後の 0.3 系列のリリース。0.3.2-beta.18 の版番号を正式なものにしたもので、各段階の変更は下のベータの節にある。0.3.1 または 0.2.x から上げるときは UPGRADING の 0.3.2 に従う: `sgw update --migrate`、`--migrate --apply`、`sgw update --apply --force`、Rebuild Container の順。

### Security

- `config.yml` は要求になった: ゲートウェイはホストで `sgw restart` により承認された設定だけを動かし、それまでドメインを一つも許さない (#797)
- ホスト側の保護: 隔離を弱める compose の設定はホストの承認が要り、ホストの記録は署名付きの件数を持つ (#820)

### Enhancement

- プラグイン: `sgw plugin install` が組み込みの Jira・Confluence・Redmine サイドカーを `sgw` が持つ compose ファイルから動かす。同じ種類を複数置くこともできる (#817)
- 人ごとの署名鍵: `relay.signing_key.fingerprint` が `"{signing_key}"` を取り、`sgw var set signing_key` で設定する。`sgw-agent whoami` が署名の状態を示す (#859)
- `sgw github <command>`: GitHub のコマンドは種類の名前の下に置かれ、`sgw-agent` も同じ。トップレベルの形は非推奨で 0.4.0 で消える (#837)
- `sgw update --migrate` は 0.3.1 や 0.2 のプロジェクト自身の変更を `compose.local.yml` に移し、`--migrate --apply` が書く。衝突には `--take-mine` で自分の値を残せる (#874)

## 0.3.2-beta.18（2026-12-14）

0.3 系列のプレリリース。`sgw restart` と `sgw recreate` が dev のセットアップの前に store を開け、セットアップは署名鍵が署名しない理由を示す。更新で変えるものはない。

### Fix

- `sgw restart` / `sgw recreate`: dev のセットアップの前に store を開け、人ごとの `{signing_key}` をセットアップが読めるようにした。まだ閉じているときは、署名は `sgw unlock` と `sgw refresh` まで待つと 1 行で示す (#881)
- `recreate` は保存済みのパスフレーズを先に試し、端末での入力は dev のセットアップの後に求める。人ごとの署名鍵があるときの端末での unlock は、セットアップをもう一度動かす (#881)
- `sgw-agent setup` は `/signing/owner` から署名鍵の状態（使える・ホストの agent に無い・閉じている・未設定・形が不正・読めない・無効）を示す。`ssh-add` を求めるのは鍵がホストの agent に無いときだけ (#881)
- 閉じていると読めた人ごとの値は報告の前にもう一度読み、unlock は refresher を起こす。`sgw refresh` で Rebuild Container なしに署名できる (#881)
- 署名ソケットの行は dev の uid と照らして誰のものかを示し、`relay.signing_key.socket_uid` のために dev の git が開けないときは警告する (#881)
- `sgw check` / `sgw verify`: 人ごとの署名鍵のヒントは Rebuild Container ではなく `sgw refresh` (#881)

## 0.3.2-beta.17（2026-12-14）

0.3 系列のプレリリース。`sgw update --migrate` が、サービスの `volumes` をマウント単位で移す。更新で変えるものはない。

### Fix

- `sgw update --migrate`: サービスの `volumes` を、Compose が重ねるとおりターゲットごとにマウント単位で移す。足した・変えたマウントは `compose.local.yml` の普通の項目になり、relay のファイルのマウントを消して `--apply` を止めていた `volumes: !override` にはしない (#878)
- `sgw update --migrate`: 消したマウントは移さないものとして示す (#878)
- `sgw update --migrate`: `.devcontainer/.env` が無いことを 1 行で示し、編集のまま残るファイルは `--take-mine` がどこにあるかを示す (#878)

## 0.3.2-beta.16（2026-12-14）

0.3 系列のプレリリース。`sgw update --migrate` が、衝突したキーにあなたの値を残す行を示し、`--take-mine` でそれを書く。更新で変えるものはない。

### Fix

- `sgw update --migrate`: あなたも sgw も変えたキーに、あなたの値を残す `compose.local.yml` の行を示す。`--take-mine <パス>` でその行を書いてファイルを移し、`--apply` は書くものにあなたの値があることを `docker compose config` で確かめる (#874)
- `sgw update --migrate`: ゲートウェイのポートを、どちらもこのホストのループバックのまま変えたものは ⚠ を付けない (#874)
- `sgw update --migrate`: docker-compose.yml が編集のまま残るあいだ、Dockerfile はそれを待ち、ほかのファイルは書く。すべてのファイルを止めるものはそう示す (#874)

## 0.3.2-beta.15（2026-12-11）

0.3 系列のプレリリース。`relay.signing_key` に人ごとの鍵のフィンガープリントを書けるようになり、`sgw-agent whoami` が署名の状態を表示する。更新で変えるものはない。

### Enhancement

- `relay.signing_key.fingerprint` に人ごとの値 `"{signing_key}"`（`sgw var set signing_key` で入れる）を書ける。無いか形が違うあいだは署名の socket は鍵を出さず、`sgw check`、`sgw-agent whoami`、`sgw-agent setup` はどの値を入れるかを表示する (#859)
- `sgw var set` は署名鍵の値を確かめ（`ssh-keygen -l` の 1 行からは fingerprint を取り出す）、`sgw login` は値を尋ね、無くても続ける (#859)
- `sgw-agent whoami` は、`relay.signing_key` があれば署名鍵の状態を表示する（`signing: optional — SHA256:… ok`）。無ければ `signing: off` (#858)

## 0.3.2-beta.14（2026-12-11）

0.3 系列のプレリリース。プロジェクト全体のサイドカーのキーが、その種類に無い操作を指していると、設定の読み込みで断る。UPGRADING（0.3.2-beta.14）を読む。

### Fix

- プロジェクト全体のサイドカーのキー（`jira:raed`）は、その種類にある操作でなければならない。無い操作は、何も拒否せずに通るのではなく、設定の読み込みと要求の承認で断る。更新する前に `sgw check` を実行する (#851)

## 0.3.2-beta.13（2026-12-11）

0.3 系列のプレリリース。関所・Web UI・`sgw audit` の一覧は、件数で止まらず最後まで読む。`sekimore issue sub` でサブ issue を扱える。Jira と Confluence の件数の上限をなくした。UPGRADING（0.3.2-beta.13）を読む。組み込みサイドカーは実験的。

### Security

- `p521` を更新した（RUSTSEC-2026-0662） (#830)
- サブ issue は、親のリポジトリと子のリポジトリの両方で `issue:update` を要し、件数の上限はない (#828)

### Fix

- Jira と Confluence: 1 回のリクエストの予算を超えた項目は「未確認」と示し、「対象の外」とは示さない (#831)

### Enhancement

- `sekimore issue sub add`、`issue sub remove`、`issue sub list`、`issue create --parent`。`issue view` は親と、サブ issue の進み具合を示す (#828)
- Web UI と `sgw audit` の一覧は最後まで読む。「Load older」、24 時間の件数は段階的に増え、途中の件数は「≥N」と示す。`sgw audit --tail N` と `--all` (#829)
- GitHub の一覧は最後まで読む。1 ページと `--after`、または `--all`。コメントは `--offset` (#832)
- 関所自身の GitHub の読み取りは、1 リクエストの予算の中で最後まで読み、一部だけを返さず、失敗して止まる (#832)
- PR の一覧、レビューのスレッド、ボードは最後まで読む。ボードは CLI が全部読む (#833)
- Jira と Confluence の件数の上限をなくした。`attachment get --id` は 1 件を直接読む (#831)

## 0.3.2-beta.12（2026-12-10）

0.3 系列のプレリリース。ホストの記録が署名つきの回数を持ち、macOS のログインキーチェーンに写しを置く。`sgw init` と最初の起動は、確かめずにプロジェクト名を渡さない。1 つのプラグインを複数のインスタンスで動かせる。プラグインは設定のスキーマを公開し、対象のルールを作る。UPGRADING（0.3.2-beta.12）を読む。組み込みサイドカーは実験的。

### Security

- ホストの記録は署名つきの回数を持ち、macOS のログインキーチェーンに写しを置く。戻された記録、消された記録、署名のない記録は断る (#820)
- `sgw record reset` で数え直す。Linux にはキーチェーンがなく、限界はドキュメントに書いた (#820)
- これより前の `sgw` に戻すと、`sgw record reset` まで `sgw` は記録を断る (#820)
- `sgw init` は、キーチェーンを読めないとき失敗して止まる (#822)
- 最初の起動は、別のプロジェクトがその名前を持つとき、このディレクトリが予約していない名前つきボリュームがあるとき、ゲートウェイが別のプロジェクトのデータボリュームをマウントしているとき、docker が応答しないとき、`DEVCONTAINER_ID` の記録を断る (#822)
- プラグインの設定は、プラグインが公開するスキーマに従わせる。`x-sekimore-secret` は `credentials` の下だけで受け付ける (#823)
- プラグインが jira、confluence、redmine に作るルールが、ゲートウェイ自身のルールより広いときは断る（`rule_wider`）。適用したルールは `plugin_rule` として監査に残す (#824)

### Fix

- `sgw init --reuse-volumes` が既存の `.env` でも動く。名前の記録がないプロジェクトは一度断り、`sgw init --reuse-volumes` で通す (#822)
- プラグインのソケットは `/run/sekimore-plugins/<name>/` の下に、インスタンスごとに 1 つ置く。ソケットの重複は断る (#821)

### Enhancement

- `plugin: <kind>` と、同じ種類の複数のインスタンス。`sgw plugin install jira --as jira-legacy` で作り、リソースはインスタンスごと (#821)
- プラグインが `config_schema` と `target_schema` を公開し、ゲートウェイが設定と対象をそれに照らして検証する (#823)
- プラグインが対象のルールを作る（`POST /rule`） (#824)

## 0.3.2-beta.11（2026-12-09）

0.3 系列のプレリリース。`sgw plugin install` が、`sgw` の持つ compose ファイルで組み込みサイドカー（Jira、Confluence、Redmine）を動かす。`sgw` はホストのプログラムをシステムのパスで実行する。`sgw check` と `sgw verify` は Docker Desktop の File sharing を警告する。UPGRADING（0.3.2-beta.11）を読む。組み込みサイドカーは実験的で、ソケットの場所が変わるため、手書きのサービスで動かしているプロジェクトは直す必要がある。

### Fix

- `sgw check` と `sgw verify` は、Docker Desktop の File sharing がホームを含んでいるとき警告する（初期の一覧は `/Users` を含む）。プロジェクトのフォルダだけに絞る手順をドキュメントと README に加えた (#815)
- ホストのプログラムは `PATH` ではなくシステムのパスで実行する (#816)
- `sgw open` は VS Code を `/Applications` かシステムのパスから探し（`SEKIMORE_VSCODE_APP`、`SEKIMORE_VSCODE_CODE` で手動で指定できる）、スクリプトを `bash -p` で実行する。`/bin/bash` のないホストでは `sgw open` を実行できない (#816)

### Enhancement

- `sgw plugin install`、`sgw plugin list`、`sgw plugin remove` で、組み込みの Jira、Confluence、Redmine サイドカーを管理する (#817)
- プラグインのサービスは `sgw` の持つ `.devcontainer/docker-compose.plugins.yml` にあり、`dockerComposeFile` に並ぶ。`sgw.toml` の `[plugins]` に記録する（`jira = "jira@gateway"`） (#817)
- 手書きのサービスで動かしているものには、`sgw plugin list`、`sgw recreate`、`sgw check` が移行の案内を出す。ドキュメントは `sgw plugin install` を使う (#817)

## 0.3.2-beta.10（2026-12-09）

0.3 系列のプレリリース。`sgw init` はプロジェクト名をホストの署名付きの記録に予約し、`sgw volumes adopt` は別の compose プロジェクトが作ったボリュームを記録する。UPGRADING（0.3.2-beta.10）を読む。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版では何も変わらない。

### Fix

- `sgw` が表示するインストールのコマンドは `--proto '=https'` を引用符で囲み、zsh が展開しないようにした (#805)
- 承認されていない `config.yml` を断ったとき、承認済みの設定を再起動することを 1 度だけ表示する。`sgw init` の次の手順に `config.yml` の承認を加えた (#808)
- `sgw check` と `sgw verify` は、別の compose プロジェクトが作ったボリュームの警告を 1 つにまとめた。`sgw volumes adopt` はそれをホストの署名付きの記録に残す。古い `sgw` はその記録を署名なしと見る (#809)
- `sgw init` はプロジェクト名をホストの記録に予約し、ボリュームが既にある名前は `--reuse-volumes`（端末では y/N、端末の外では `--yes`）がなければ断る。新しい `.env` を書くときは Docker が動いている必要がある (#810)

## 0.3.2-beta.9（2026-12-08）

0.3 系列のプレリリース。`config.yml` は申請になった。ゲートウェイはホストで承認された設定だけを動かすので、端末で `sgw restart` を一度実行して承認する。それまでゲートウェイはどのドメインも許さない。`sgw` はホームの外に置く。UPGRADING（0.3.2-beta.9）を読む。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版では Jira サイドカーのカスタムフィールドと `--jql` が変わる。

### Security

- **挙動の変更**: `config.yml` は申請になった。ゲートウェイはホストで承認された設定だけを動かし、自分の DB に持つ。端末で承認する（`sgw restart`）までは、どのドメインも許さない (#797)
- `config.yml` に追従する reload と `freeze` は、何も適用しなくなった (#798)
- `sgw` は `docker` を固定のパスで、`DOCKER_CONFIG=/var/empty` のもと、`unix://` のデーモンにだけ向けて実行し、pull は匿名で行う。`SGW_DOCKER` と `SGW_DOCKER_HOST` で実行ファイルとデーモンを指す (#796)
- macOS では保管庫のパスフレーズを `/usr/bin/security` で読み書きする (#787)
- `keychain-set` は `login.keychain` に書く (#794)
- `sgw` はホームの外に root のものとして置く（`/usr/local/bin`、または `sudo` で `/opt/sgw/bin`）。`sgw update` はそこではインストールのコマンドを表示し、`check` と `verify` は警告する (#801)
- `sgw check` と `sgw verify` は共有ボリュームを警告する (#788)

### Fix

- **挙動の変更**: ループバックのポートは承認で尋ねなくなった。以前にループバックのポートの行を含めて承認した組は、もう一度尋ねられる (#786)
- `sgw init` はプロジェクトの名前をディレクトリから付け、サンプルの名前は付けない (#776)
- `DEVCONTAINER_ID` が空だと、名前が空のスタックを作らず `docker compose` を止める (#788)
- Jira: `--jql` は対象が読むカスタムフィールドだけを受ける。`text~`、`filter`、アプリのフィールドは拒み、`Sprint`、`Epic Link`、`Rank` は `read_fields` が要る。古い `--next` のトークンは拒む (#795)

### Enhancement

- Jira: `issue show` は `fields` の生の `customfield_` を表示しなくなった。見たいフィールドは `read_fields` に加える (#732)

## 0.3.2-beta.8（2026-12-08）

0.3 系列のプレリリース。macOS では承認の鍵がログインキーチェーンに移り、承認がもう一度必要になる。UPGRADING（0.3.2-beta.8）を読む。`pr comments` と `issue comments` の `--last` はこの版のゲートウェイが要る。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版では変わらない。

### Security

- **挙動の変更**: macOS では承認の鍵をログインキーチェーンに置き、`/usr/bin/security` で読み書きする。古い `~/.config/sgw/approvals.key` は無視し、すべてをもう一度承認する (#768)
- 権限のある dev コンテナが届く範囲をドキュメントに書いた (#781)

### Fix

- `sgw recreate`、`restart`、`update --apply` は、sgw が書いたとホストの記録にある雛形と比べる。記録が無いときは、一部が sgw 自身の変更かもしれないと注記する (#782)
- `pr comments` と `issue comments` は最初のページより先も読み、`--last N` で新しい N 件を読む。`--last` はこの版のゲートウェイが要る。古いゲートウェイでは CLI が終了コード 1 になる (#779)
- 返信への `pr reply` はスレッドの最初のコメントに付き、ほかの PR のコメントは拒む (#779)

## 0.3.2-beta.7（2026-12-07）

0.3 系列のプレリリース。`sgw update --apply` は、編集した sgw のファイルがあると止まる。移し方、Web UI のポート、コミット署名は UPGRADING（0.3.2-beta.7）を読む。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版では変わらない。

### Security

- **挙動の変更**: Web UI は `127.0.0.1` にだけ公開する。ポートを編集していたプロジェクトは `"127.0.0.1:<port>:8080"` と書く。`sgw web` は 127.0.0.1 を開く (#758)
- **挙動の変更**: コミットの署名はホストの鍵（`relay.signing_key`）だけで行う。dev は鍵を作らず、古い秘密鍵は消す。鍵が無いとコミットは無署名で、`sgw check` が警告し、署名を求めるリポジトリは push を拒む (#761)
- **挙動の変更**: 隔離を弱める compose の設定はホストの承認が要る（`~/.config/sgw/approvals.key` で署名）。`recreate`、`restart`、`update --apply` が確認し、承認されていない設定は `sgw verify` が FAIL にする (#765)
- Web UI の Approvals タブが compose の設定とその承認を読むだけで示す (#766)

### Fix

- `sgw verify` は dev の調べを root 所有のディレクトリだけの固定 PATH で動かす (#757)
- `sgw verify` は dev のネットワークを dev の外のコンテナから調べる (#763)
- 不安定なテストでビルドが落ちないようにした (#755)

### Enhancement

- **挙動の変更**: sgw のファイルとプロジェクト自身のファイルを分けた。`.sgw-new` は無くなり、変更は `compose.local.yml`、`Dockerfile.local`、`devcontainer.local.json`、`scripts/post-create.local.sh` に置く。編集した sgw のファイルがあると `sgw update --apply` は止まる (#762)
- **挙動の変更**: `sgw update --migrate` はプロジェクトの編集をどこへ移すかを示し、`--migrate --apply` が書く (#764)
- dev の `sgw-agent` は署名されたものをゲートウェイから受け取る。古いゲートウェイでは dev が自分のものを使い、そう表示する (#759)

## 0.3.2-beta.6（2026-12-04）

0.3 系列のプレリリース。`sgw update --apply` のあと `sgw.toml` をコミットする。プロジェクトの版の指定が 1 つになってここに入る。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版で挙動が変わる。使っている場合は **挙動の変更** の行を読む。

### Fix

- **挙動の変更**（Jira、Confluence）: `page show` と `issue show` は本文の前にヘッダ行を 1 行出す。Jira の markdown は文中の HTML エンティティを戻す (#747)

### Enhancement

- **挙動の変更**: `sgw.toml` の `[sekimore] version` がゲートウェイ、サイドカー、base の版の唯一の指定になる。`sgw update --apply` が `.devcontainer/` のタグをそこから書くので、そのあと `sgw.toml` をコミットする。指定とずれたファイルは報告する (#740)
- **挙動の変更**: ゲートウェイが `sgw-agent` を配る。dev コンテナはそれを root 所有で `/opt/sekimore/bin` に入れ、ゲートウェイの版を動かす。入れられなければイメージ内のものを使う (#742)
- `sgw check` と `sgw verify` は独立した調べを並べて動かす（`verify` は exec が遅い環境で 17 秒が 2 秒）。`--timing` で各段階と合計を stderr に出す。stdout は変わらない (#739)

## 0.3.2-beta.5（2026-12-03）

0.3 系列のプレリリース。プロジェクトに求めることはない。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版で挙動が変わる。使っている場合は **挙動の変更** の行を読む。

### Fix

- **挙動の変更**（Confluence）: `page children` と空の結果は行を出す（`(no results)`）。最後の部分は `complete: true` を持つ。CJK のワイルドカード検索にヒントを出す (#711)
- Jira: どれにも合わない種類名は引用符つきで送る。末尾を過ぎたコメントの offset は断る (#712)
- **挙動の変更**: `pr list` は GraphQL で表示する項目だけを読む。新設定 `relay.limits.upstream_body_max_bytes`（8 MiB）が GitHub の応答の上限で、超えたら 1 行で断る。panic は 1 行と終了コード 1 (#733)
- **挙動の変更**: `sgw recreate` と `sgw restart` はゲートウェイのあとサイドカーにも作用し、サイドカーが失敗すると終了コード 1。`--gateway` と `--sidecars` で片側だけ (#734)

### Enhancement

- **挙動の変更**（Confluence）: `page show --format markdown|text|raw`、既定は markdown。対象の外のページと添付は同じ答えで、`page show` は 404 でなく 403 になる (#721)
- **挙動の変更**（Jira）: `issue show --format markdown|text|raw`、既定は markdown。Jira の標準フィールドを出し、関連する課題は対象に絞る (#728)
- **挙動の変更**（Confluence）: `page attachments` と `attachment get`。`--json` の添付は新しい形。ファイルは `~/sekimore-files` の下にだけ書く (#719)
- Jira の `issue attachments` と `attachment get`。共通の上限 `attachment_max` と `attachment` 権限 (#735)
- Jira と Redmine の `meta` は対象が絞る値を列挙する。フィルタと設定は ID を取る (#722)
- 組み込みサイドカーはサービスへの呼び出しの間隔を保ち、`Retry-After` を伝える (#725)
- `relay.redact` は組み込みが返す文の秘密をマスクする。長い文は部分に切る前に、JSON と ADF も。既定はオフ (#723)
- Confluence の対象はページの木を ID のほかタイトルでも指せる。`/` は区切り、`\/` は文字としての `/` (#724)

## 0.3.2-beta.4（2026-12-02）

0.3 系列のプレリリース。プロジェクトに求めることはない。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版で挙動が変わる。使っている場合は **挙動の変更** の行を読む。

### Fix

- **挙動の変更**: `sgw-agent --json` は stdout に JSON を 1 つだけ出す。メッセージがあるときは `message` フィールドに入る (#695)
- **挙動の変更**（Confluence）: 検索の文字列はエスケープした CQL の 1 つの文字列として送る。クエリは単語、"フレーズ"、末尾の `*` で、演算子は単語として読む (#702)
- Data Center の Confluence: `page tree` と `page children` は children の呼び出しを使う。何も出さない木は、読み取りの消費にも触れない (#702)
- **挙動の変更**（Jira）: フィルタの名前は ID で解決し、翻訳済みでも未翻訳でも通る。`issue show` は範囲外の課題を、無い課題と同じに断る。空白を含むラベルは断る (#703)

### Enhancement

- **挙動の変更**（Confluence）: `page show` は 30,000 文字ずつ返す。`--offset`、`--max`、`--outline` がある。途中の部分は `complete: false` を持つ (#706)
- **挙動の変更**（Confluence）: 一覧と検索は 1 ページ 1 行で出す (#704)
- Confluence の一覧と検索に `--tz`。日時を読むタイムゾーンを決める (#705)
- Jira の `issue show` は `--comments-offset` でコメントをページ送りする (#703)

## 0.3.2-beta.3（2026-12-02）

0.3 系列のプレリリース。プロジェクトに求めることはない。組み込みサイドカー（Jira、Confluence、Redmine）は実験的で、この版で挙動が変わる。使っている場合は **挙動の変更** の行を読む。

### Fix

- **挙動の変更**（Confluence）: `body.allow: ["*"]` は安全と分かっているマクロだけを許す。ほかは名前で書く。ユーザーのメンションには `body.allow` の `mention` が要る。ラベルで絞ったターゲットでは `page create` を断る (#679)
- Data Center の Confluence: 一覧と検索が項目を出す。祖先やラベルのない結果は、規則が要るときだけ ID で読み直し、それでも分からなければ外す (#674)
- **挙動の変更**（Redmine）: 一覧は ID の新しい順。更新順は `--sort updated`。`transitions` のあるターゲットでは `tracker_id` を断る。すでにあるステータスへの変更はエラーにしない (#675)
- **挙動の変更**（Jira）: 書き込みは、書き込みの除外に加えて読み取りの除外にも従う。課題タイプは ID で引き、Cloud のページトークンはクエリごと封をし、検索は `updated`、次いでキーの順 (#688)
- `sgw-agent` が、ターゲットの一覧の項目を次ページのメッセージと一緒に出す。以前はメッセージだけだった (#672)

### Enhancement

- **挙動の変更**: `sgw-agent` は項目の `text` を、JSON のあとに文字として出す（`page show`、`issue show` も同じ）。`--json` では JSON に残る (#688)
- **挙動の変更**: Jira と Redmine の一覧・検索の項目は短い固定の形で、`line` を持つ。`sgw-agent` は `line` を出す。`show` は課題の全体を出す。`--json` は全項目 (#689)
- Confluence の `page children` と `page tree` で配下のページを一覧する。`sgw-agent` は木をインデントした木として出す (#686)
- Jira・Confluence・Redmine の一覧と検索に `--since`、`--sort updated`、`--assignee`、`--author`、`--updated-by`。Redmine に `--updated-by` はない (#683)
- Jira と Redmine に絞り込み `--status`、`--type`、`--priority`、`--version`、`--parent`、`--due`、`--label`、`--created-since` (#689)
- `--tz` と `relay.sidecars.<name>.timezone` で、組み込みが日時を読むタイムゾーンを決める。既定は UTC (#687)

## 0.3.2-beta.2（2026-12-02）

0.3 系列のプレリリース。プロジェクトに求めることはない。`docker-compose.relay.yml` の `sekimore-github` に `depends_on` を手で足したプロジェクトは、`sgw update` で `.sgw-new` が出ることがある。その場合は取り込む。

### Fix

- `sgw-agent setup` が、大きなサブネットでは自分の /24 全体を試す。/16 の `.3` にある gateway が見つかる。テンプレートの `sekimore-github` は gateway に依存する (#665)

### Enhancement

- 組み込みサイドカー（Jira、Confluence、Redmine）が任意の `path` を取り、コンテキストパスの下にあるインスタンス（Data Center や Redmine に多い）を指せる (#667)

## 0.3.2-beta.1（2026-12-02）

0.3 系列のプレリリース。プロジェクトに求めることはない。新しい権限は既定で無効で、組み込みサイドカー（Jira、Confluence、Redmine）は試験的で、`config.yml` に書かなければ何もしない。

### Enhancement

- サイドカーのプロトコルに版がつく。gateway が話せる版を送り、サイドカーが `protocol` で答え、合わなければ両方の版を示して断る。`protocol` のないサイドカーはこれまでどおり受け付ける。サイドカーは `unsupported` と答えられる (#623)
- 権限の書き方がサービスに依らない形になる。`relay.project.permissions` はサービス、論理名、`allow` / `deny` の順の map を取る。サービスでないキーは 0.3.1 と同じく警告して無視する (#625)
- `sgw update --apply` が forge サイドカーも含め、すべての pin を動かす。`sgw check` と `sgw verify` は、サイドカーの pin が gateway と違うと警告する (#653)
- `issue list` と `pr list` がマイルストーン、担当者、作成者、日付、並び順で絞れ、`pr list` はラベル、レビュー依頼先、draft でも絞れる。マイルストーンを示し、PR にはレビュー依頼先とレビューの状態も示す。0.3.1 の行は変わらない (#654)
- `issue milestone` と `pr milestone` がマイルストーンを設定・解除し、`milestone list` が読む。新しい権限 `issue:milestone` と `pr:milestone` は既定で無効。権限は 38 個になる (#654)
- `project list` が絞り込み（`--status`、`--field`、`--iteration`、`--assignee`、`--milestone`、`--labels` など）と `--json` に対応し、`project summary` が項目を Status または担当者ごとに数える (#655)
- コマンドサイドカーにターゲットが入り、gateway の中で動く組み込みコマンドサイドカーの枠組みができる。`sgw check` と `sgw verify` は組み込みごとの `/verify` を呼ぶ (#656)
- 組み込みの Jira サイドカー（試験的）。Cloud と Data Center。`config.yml` に書いた Jira プロジェクトの issue だけを読み書きする。設定しなければ無効 (#657)
- 組み込みの Confluence サイドカー（試験的）。`config.yml` に書いたスペースのページを読み、コメントを付ける。Cloud と Data Center。設定しなければ無効 (#658)
- Confluence サイドカー（試験的）。ページの作成と更新を、それぞれ別の権限で。本文はターゲットが許すものだけを検査して通す (#660)
- 組み込みの Redmine サイドカー（試験的）。`config.yml` に書いた Redmine プロジェクトの issue と wiki ページだけを扱う。設定しなければ無効 (#659)

## 0.3.1（2026-12-02）

### Enhancement

- `issue list` と `pr list` が担当者を示す（テキストの行に `assignees: a, b`、担当者のいない項目には何も足さない。`--json` では `assignees`）。gateway より古いサイドカーでは、一覧は動き、担当者が出ないだけ (#647)

## 0.3.0（2026-12-01）

0.3 系列の最初のリリース。0.2 と互換の版で、gateway を Rust で書き直し、イメージから Python をなくした。0.2 のプロジェクトの `config.yml` と `sgw` / `sgw-agent` のコマンドは、UPGRADING に挙げた例外を除きそのまま動く。gateway の後ろに新しく入ったもの（0.3.0 では試験的）: forge リレー（GitHub API をサイドカー経由で）とコマンドサイドカー。dev の base は Debian 12（0.2 と同じ素のタグ）か Debian 13（`-trixie`）。移る前に UPGRADING の「0.2 から 0.3 へ」を読むこと。0.2.88 からは `sgw update --apply --to 0.3` で移る。以下は 0.2 からの変更のうち運用者が知っておくべきもの。残りは下のプレリリースの節にある。0.3.0-beta.2 からは、版番号とドキュメントのほかは何も変わっていない。

### Security

- Web UI は表示するすべての値をエスケープし、Content-Security-Policy 付きで配信する。dev で決めた DNS クエリ名で、運用者の画面にスクリプトを入れられた (#614)
- Squid が書く行はすべて `proxy_logs` の行になる。デコードできないバイトや壊れた行で、クライアントがリクエストをログのデータベースから外せた。そのような行は新しい `note` 列に印が付く (#589)

### Fix

- `allow_ips` / `block_ips` の 1,024 個を超えるアドレスの範囲は、途中で切らずに拒否する（切ると `block_ips` の範囲の一部が開いていた）。そうした範囲があると gateway は起動しない。CIDR で書くこと。`sgw config` が示す (#584)

### Enhancement

- gateway の中核（DNS、ファイアウォール、Squid の管理、起動、reload、監視）は Rust で動く。同値性の検査で 0.2 の Python と突き合わせてある。名前を変えて置き換える保存も検知し、停止は約 1 秒で終わる (#565)
- gateway のイメージに Python は無い。`debian:trixie-slim` の上に作り、インタプリタも `uv` も pip もない。`rust` 以外の `SEKIMORE_CORE` があると起動しない。0.3.0-alpha.5 より前の `sgw` は先に更新すること (#573)
- GitHub は forge リレーのインターフェースの後ろに置かれた。`relay.sidecars.github` で、エージェントの API 呼び出しを `sekimore-github` サイドカーに通す。無ければ 0.2 と同じく gateway が API を扱う (#333)
- コマンドサイドカー（0.3.0 では試験的）: サイドカーが独自のコマンド（`sgw-agent <sidecar> …`）を持ち、gateway が検査して監査する。`docs/sidecar-protocol.md` を参照 (#367)
- dev の base を Debian 13（`<version>-trixie`）でも公開する。素のタグは Debian 12 のまま。`sgw init --debian` で選び、`sgw update` はプロジェクトの Debian を保つ (#514)
- 雛形は言語を `/opt/mise` に読み取り専用で入れ、`/usr/local/share` は root のまま。0.2.73 より前の雛形のやり方で言語を入れる Dockerfile は変更が要る (#377)
- Web UI は `sekimore-relay serve` が配信する。`/docs`、`/redoc`、`/openapi.json`、リクエストごとのアクセスログは無い (#503)
- `sgw update` はプロジェクトの系列に留まり、新しい系列を知らせる。0.2.87 からは `--to 0.3` で 0.2 のプロジェクトを移す。0.3.0 の alpha か beta のプロジェクトは、ただの `sgw update --apply` で 0.3.0 に移る (#621)
- `sgw verify` は gateway、各サイドカー、dev の base が、プロジェクトの固定した版で動いているか確かめ、直し方（`sgw recreate` か Rebuild Container）を示す (#586)

## 0.3.0-beta.2（2026-12-01）

### Fix

- 0.3 の雛形の Dockerfile が 0.2 のものより遅れていた。0.2.87 から移したプロジェクトは Rust のツールチェーン（`/opt/rustup`）を失い、Python の attestation 設定は 1 コマンドではなくイメージ全体に掛かっていた。雛形はまた 0.2.87 のものになった (#635)
- 影響を受けるのは、0.3.0-alpha・beta の雛形に移した、またはその雛形で作ったプロジェクト。`sgw update --apply` で取り込む。Dockerfile を編集していたら `Dockerfile.sgw-new` を取り込む (#635)
- `tools/` は、0.3 の雛形か base が、0.2 の系列にある行を失うと失敗する (#635)
- `sgw update` は、プロジェクトの系列を下げない。何もインストールする前に断り、戻る手順を示す。セルフアップデートの後で止まったときは、前の `sgw` に戻す方法を示す (#636)
- `sgw recreate` は、プロジェクトの compose ファイルがもう定義していないサービスのコンテナを取り除く（0.2 に戻した後に残る 0.3 のサイドカーなど） (#636)
- 文言: バージョン表の列、古い対象を古いと表示、ピンだけが変わる雛形の変更をそう表示、系列をまたいでも名前が変わらないコマンドの一覧（help） (#636)

### Enhancement

- 別の系列に移るとき、プレビューと `--notes` は、もう一方の系列の `sgw` が示せないもの（ファイル一覧と UPGRADING の節）と読む場所を伝える。`sgw update --notes --since X.Y.Z` (#636)
- 0.3 の `sgw` は、移行が系列をまたぐとき、UPGRADING の節に「0.2 から 0.3 へ」を挙げる (#636)
- Docs: UPGRADING の「0.2 から 0.3 へ」を、往復の試行の後で直した (#636)

## 0.3.0-beta.1（2026-12-01）

最初のベータ版。0.3.0 は 0.2 互換の版として機能がそろった。0.3.0 の前に残っているのは、実際の 0.2 のプロジェクトで移行を試すこと。

### Security

- russh 0.65.2 -> 0.65.4。0.65.3 と 0.65.4 で直された脆弱性のため（GHSA-xm3f-jwj9-3x8m、GHSA-7qgr-cjxw-6vjf） (#626)

### Fix

- Linux のホストで、セルフアップデートの後に `sgw update` をやり直すと失敗した。置き換えられたバイナリのパスが「... (deleted)」と読めたため (#621)

### Enhancement

- `sgw update` はプロジェクト自身の系列（0.3.x）に留まる。新しい系列は取らず、コマンドつきで知らせる。`--to X.Y` と `--to X.Y.Z[-pre]` で選べる。`sgw self-update` も自分の系列に留まる (#621)
- 0.2.87 以降のプロジェクトは `sgw update --apply --to 0.3.0-beta.1` でこの系列に移る (#621)

## 0.3.0-alpha.11（2026-12-01）

0.3.0-alpha.10 はタグだけが打たれ、公開されていない（公開に失敗した）。この版に、その内容がすべて入っている。

### Security

- Web UI は、データ由来の値（DNS クエリ名＝dev のクライアントが決める、解決されたアドレス、設定値）をエスケープせずにページへ入れていた。dev のクライアントが運用者の画面にマークアップとスクリプトを入れられた。更新すること (#614)
- すべての値をエスケープし、インラインのハンドラをなくし、Content-Security-Policy と `nosniff`・no-referrer のヘッダ付きで配信する。Web UI は読み取り専用で、状態を変えるエンドポイントはない (#614)
- プロキシの follower は、ノーブレークスペース（U+00A0）を含む URL を丸ごと記録する（行の `url` がそこで切れていた）。ダッシュボードは制御文字と双方向制御文字をエスケープして見えるように表示する (#612)

### Fix

- `scripts/release-tags.sh` は、プレリリースでも入力を読む。0.3.0-alpha.10 の公開はこれで失敗した (#616)
- アクション `UNKNOWN` にダッシュボード上の専用スタイルを付けた（以前は blocked として描かれていた） (#601)
- `sgw verify` は、AI ツールが無いと警告するのをプロジェクトが求めたものだけにする。`sgw-install-ai` は入れたものを `/etc/sgw-ai-tools` に記録する (#602)
- `sekimore-relay config` と `sgw-agent whoami` の board の行は、呼び出しが解決するリポジトリとそのモードで判断する (#604)
- 古い系列のリリースが `latest` や `X.Y` タグを戻すことはなく、プレリリースはどれも取らない。決めるのは `scripts/release-tags.sh` で、Release の公開時に `Latest Release` ワークフローが動く (#608)

### Enhancement

- `sgw` がプロジェクトの固定した版より古いと、`sgw verify` は失敗し、`sgw recreate` と `sgw check` もそう伝える (#603)
- ドキュメント: 0.3.0 は 0.2 互換の版で、コマンド型サイドカーは 0.3.0 では実験的。UPGRADING に 0.2 から 0.3 への手順と引き継がれないものを載せた (#611)

## 0.3.0-alpha.9（2026-11-30）

### Security

- Squid が書く行はすべて `proxy_logs` の行になる。デコードできないバイト、既知の一覧にない結果、壊れた行で、クライアントが自分のリクエストをログのデータベースから外せた。そのような行は新しい `note` 列に印が付く (#589)
- プロキシの follower は、読み取り・オープン・シークの失敗で止まらず再試行する。gateway は読んでいないリロード窓のファイルを消したり置き換えたりしないので、運用者の `reload-freeze` が残る (#589)

### Fix

- `allow_ips` / `block_ips` の 1,024 個を超えるアドレスの範囲は、設定を読むときに拒否される（起動時は gateway が起動せず、リロードは拒否）。以前は途中で切られ、`block_ips` の範囲の一部が塞がれなかった。CIDR で書くこと (#584)
- `sgw config` と `sgw verify` は、大きすぎる `allow_ips` / `block_ips` の範囲を、それを覆う CIDR とともに報告する (#584)
- `sekimore-relay config`、`sgw-agent whoami`、Web UI は、読み取り専用リポジトリの権限を `authorize` の判断どおりに表示する。プロジェクトの書き込み権限ではなく、読み取りだけ (#585)
- プロキシの follower は、ローテートされた `access.log` を `tail -F` と同じく名前で追い、その場で切り詰められたファイルは先頭から読み直す (#583)
- `firewall_blocks` は IPv6 の送信元アドレスを丸ごと記録する（`2001:db8::1` が `2001` に切れていた） (#583)
- `maint reload-status` は gateway 自身が開いた窓を `/data/reload-window.json` から読み、過ぎたら閉じていると答える (#583)

### Enhancement

- dev の起動時に、gateway が dev と別の版で動いていればそれを示し、ホストで `sgw recreate` するよう案内する (#586)
- `sgw verify` は gateway、各 forge サイドカー、dev の base が、プロジェクトの固定した版で動いているか確かめ、直し方（`sgw recreate` か Rebuild Container）を示す (#586)

## 0.3.0-alpha.8（2026-11-30）

### Security

- 0.2.85 から取り込んだ（組み込み経路とサイドカー経路の両方）: `pr merge` は、base が `repos[].bases` の外、または head が `push` の外か fork にある pull request を、`merge_any_head` が true でない限り拒否する。`bases` にブランチを足すか設定すること (#579)
- 版が混在するとき: 古いサイドカーはこの gateway のマージ検査に答えられず、`sgw recreate` まで `pr merge` は案内付きで拒否される。新しいサイドカーは古い gateway からのマージを拒否する (#579)
- curve25519-dalek 5.0.0 -> 5.1.0。RUSTSEC-2026-0620 のため (#576)

### Fix

- 0.2.85 から取り込んだ: fork の pull request への `pr merge --delete-branch` が、同名のこのリポジトリ自身のブランチを消していた。head が同じリポジトリにあるときだけ消す (#579)
- 0.2.85 から取り込んだ: `sgw-agent`、`sekimore-relay`、`sgw` の一覧コマンドは、読み手が先に終わっても（`... | head`）"Broken pipe" でパニックせず、静かに終わる (#579)

### Enhancement

- gateway のイメージから Python がなくなった。`debian:trixie-slim` の上に作り、インタプリタも `uv` も Python のパッケージもない。リポジトリにもない。圧縮サイズは 96 -> 80 MB（arm64） (#573)
- `SEKIMORE_CORE=python` は効かなくなり、あると gateway は起動を拒否する。`sgw recreate` の前に compose ファイルからその行を消すこと (#573)
- 0.3.0-alpha.5 より前の `sgw` は先に更新すること。gateway の中で Python を動かしていたコマンドは、その旨を告げて失敗する (#573)

## 0.3.0-alpha.7（2026-11-29）

### Security

- 0.2.83 から取り込んだ: 起動時の事前解決が、`allow_domains` にあってもブロック、無視、または `deny` ハンドラーの対象になっている名前を許可していた。DNS サーバー自身の問いで判断する (#551)
- 0.2.84 から取り込んだ: 生成される `squid.conf` が、`resolve_allow_cidrs` または gateway 自身のネットワークのアドレスへの要求を、名前に関わらず許可していた。例外はアドレスの拒否を外すだけになる (#560)
- 0.2.84 から取り込んだ: プロジェクトの Squid テンプレートに `http_access allow allowed_destinations` があると、その行を示して拒否する。その行を消すこと (#560)

### Fix

- 0.2.84 から取り込んだ: 雛形から作ったプロジェクトは、Squid のテンプレートが gateway の読まない場所にマウントされていた。その場所も読み、`sgw verify` は Squid が生成された設定で動いているかを確かめる (#562)

### Enhancement

- gateway の中核（DNS、ファイアウォール、Squid の管理、起動、reload、監視）は既定で Rust（`sekimore-relay gateway --core`）で動く。同値性の検査で Python の中核と突き合わせてある (#565)
- 中核は Python のオーケストレーターを `sekimore-relay gateway` の中に Rust で書いたもので、同値性の検査に比較を足した。`gateway --core` で動く (#556)
- gateway サービスの compose の環境に `SEKIMORE_CORE=python` を書くと（`config.yml` には書かない）、この版だけ Python の中核を使える。次の版で消える。未知の値では起動しない (#565)
- 保存した `config.yml` は、エディタの書き方に関わらず検知される。Python の監視は名前を変えて置き換える保存を見逃していた。1 秒以内の 2 回の保存は 1 回として反映される (#565)
- `docker stop` と `sgw recreate` は、10 秒ではなく約 1 秒で gateway を終える。後始末をし、その間は何も転送しない (#565)
- 中核が終了したら、既定の拒否を保ったまま再起動する（以前はコンテナが止まった）。既定の拒否を設定できないときだけ止まる (#565)
- 0.2.83 から取り込んだ: `repos[].bases` の要素に glob を書ける（`bases: [main, "feat/*"]`） (#555)

## 0.3.0-alpha.6（2026-11-29）

### Security

- 0.2.81 から取り込んだ: reload が `resolve_deny_cidrs`、`resolve_allow_cidrs`、`proxy.direct_egress` を反映する。これまでは再起動まで古いままで、前の 2 つは何も言わなかった。更新すること (#534)
- 0.2.81 から取り込んだ: reload が、いま拒否される範囲のアドレスで許可した名前の許可を取り下げ、範囲が変わったら DNS キャッシュを空にする。反映できないキーは、キー名をログに出し、古い値をすべての箇所で保つ (#534)
- 0.3.0-alpha.5 の訂正: alpha.5 は「`direct_egress: deny` への切り替え後、reload がすべての許可を取り下げる」と書いたが、実際は取り下げなかった。reload が切り替えを DNS に渡していなかったため、この版まで何も取り下げられなかった (#534)
- 0.2.81 から取り込んだ: 上流 proxy の資格情報の hold は、`{key}` 参照でストアが locked または使えないときも保たれる。ストアの資格情報が使えないときは、約 5 秒後の最初の確認ではなく起動時から hold する (#536)
- 0.2.81 から取り込んだ: 上流 proxy のユーザー名とパスワードはエスケープして Squid の設定に書く。Squid のエラー出力はパスワードを引用するので、ログに出す前にマスクする (#536)

### Enhancement

- 0.2.80 から取り込んだ: gateway イメージは `docker.io` の代わりに `docker-cli` を入れ、Recommends も入れない。展開後 646MB -> 308MB。`sgw shell` から `git`、Docker エンジン、Debian の `python3`、`less` は消える (#528)
- 0.2.82 から取り込んだ: gateway イメージは `uv`、`pip`、`dig`、`nslookup` を持たない。`sgw shell` では `dig` の代わりに `getent hosts` が同じことを答える (#545)
- ファイアウォール、静的アドレス、ホスト側のルールを Python と並べて Rust で書き、同値性の検査で Python と突き合わせた。まだ動いている gateway には組み込んでおらず、動作は変わらない (#522)
- DNS サーバーを Python と並べて Rust で書き、同値性の検査で Python と突き合わせた。まだ動いている gateway には組み込んでおらず、動作は変わらない (#529)
- Squid の管理を Python と並べて Rust で書き、同値性の検査で Python と突き合わせた。まだ動いている gateway には組み込んでおらず、動作は変わらない (#539)

## 0.3.0-alpha.5（2026-11-28）

### Security

- 0.2.79 から取り込んだ: `allowed_ports` が空（既定）のとき、reload で allow_domains から外した名前が再起動まで許可されたままだった。`remove_domain` が `setup_domain` の足したルールを消すようにした。更新すること。再起動でも解消する (#513)
- 0.2.79 から取り込んだ: reload のあと、DNS がもう許可しない名前の許可をすべて取り下げる。外したワイルドカード配下、新たに block した名前、relay に移した名前、`direct_egress: deny` に切り替えたときの全名前 (#513)
- 0.2.79 から取り込んだ: フィルタ表の flush、INPUT/FORWARD の DROP ポリシー、`block_ips` ルールの挿入に失敗したら、gateway は起動を拒む（exit 1）。proxy のログ追尾は UTF-8 でない行を数えて読み飛ばす (#516)

### Enhancement

- ログの追尾と `maint` を Rust にした。新しいプロセス `sekimore-relay gateway`（終了すると再起動される）が追尾を持ち、`sekimore-relay maint` が reload 窓とデータベースのコマンドを持つ（`python -m src.maint` は橋渡し）。`sgw` は gateway の中の Python を要らなくなった (#509)
- 追尾はコンテナの起動とともに始まり、proxy の追尾は `access.log` を待つ。`maint` の `--help` と拒否の文言は argparse のものと違う (#509)
- base イメージを Debian 13 向けにも `<version>-trixie` として `<version>-bookworm` と並べて公開する。素のタグは Debian 12 のまま。`sgw init --debian` で選び、`sgw update` はプロジェクトの接尾辞を保つ (#514)
- このリポジトリ自身のツールと検査を Python から Rust（`tools/`）にした。イメージは変わらない (#508)
- 0.2.79 を取り込んだ (#518)

## 0.3.0-alpha.4（2026-11-28）

### Enhancement

- `examples/` のサイドカーの雛形を Go（標準ライブラリのみ）にして Dockerfile を付けた。`sidecar.py` は無くなった。Python 版の雛形のコピーは、そのまま動く (#500)
- Web UI を `sekimore-relay serve` が配信する。`serve` は常に起動し、git-relay がなければ Web UI だけ動く。`fastapi`、`uvicorn`、`websockets`、`python-multipart` は無くなった (#503)
- Web UI に `/docs`、`/redoc`、`/openapi.json` は無い。リクエストのログは debug のときだけ。接続数に上限（HTTP 128、WebSocket 64）。「upstream auth」の表示は unlock から最大 1 秒遅れることがある (#503)
- `serve` は終了すると再起動される。そのときストアは再び `sgw unlock` が要る (#503)
- `config.yml` を Python と同じ読み方で Rust でも読み、両者を比べる試験を加えた。動いている gateway は変わらない。gateway を Python から移す最初の一歩 (#502)

## 0.3.0-alpha.3（2026-11-27）

### Security

- url 2.5.8 -> 2.5.9 と form_urlencoded 1.2.2 -> 1.2.3 (RUSTSEC-2026-0592)。0.2.78 から取り込んだ (#488)

### Fix

- gateway は allow list の名前解決を待たずに DNS を開く。名前は 8 つずつ、1 つ 15 秒までで引くので、上流の resolver に届かなくても DNS が何分も閉じたままにならない (#483)
- 上流が relay のトークンに 401 を返したときは、そのとおりに報告して `sgw login` を案内する。board の拒否、`sgw verify`、`sgw check` が対象で、`sgw check` はトークンが受け入れられるかを上流に尋ねる (#484)
- relay が応える名前の実アドレスは、gateway 自身からの問い合わせとキャッシュの更新でも allow ipset に入れない。ほかの経路では以前からそうだった (#486)
- サイドカー経由でも `ci log` が動く。gateway がリダイレクト先のジョブログを、資格情報なし、https、公開アドレスだけで取る。API クライアントは API の origin の外へのリダイレクトを辿らなくなり、プライベートアドレスのストレージは拒否される (#491)
- `issue update --help` の `--title` に固有の文言を出す。`sgw update` の表がプレリリースでも崩れない (#489)

### Enhancement

- `sgw recreate` が `config.yml` のサイドカーの `sekimore-<name>` サービスも作り直す。コマンドサイドカーの追加は Rebuild Container ではなく `sgw recreate`。雛形の README に、変更ごとに必要な操作を載せた (#489)
- `/describe` に 1 行の `about` を任意で書け、`sgw-agent --help` がサイドカーの説明として表示する。サイドカーが端末に出す文字列を gateway が検査し、help に改行や `[` `]` を含む describe は拒否される (#489)
- 0.2.78 を取り込んだ (#492)

## 0.3.0-alpha.2（2026-11-17）

### Security

- 0.2.75 〜 0.2.77 を取り込んだ: crypto-bigint と ctutils (#457)、`audit` を落としていた勧告に対する dnspython、opentelemetry-api、certifi、quinn-proto、quinn-udp、russh、rusqlite、rustix、pageant の更新 (#475)

### Enhancement

- base イメージは `/usr/local/share` をユーザーに渡さなくなった。雛形は言語を root で `/opt/mise` に読み取り専用で入れ、`installs-default` へのコピーはしない。rust は各人のものになる。プロジェクトの Dockerfile の移し方は `docs/languages.ja.md` (#377)
- 0.2.73 〜 0.2.76 を取り込んだ: mise 2026.10.17 と root 用の共有 `/opt/mise` (#441)、`MISE_PROJECT_ROOT` からプロジェクトを取らない (#446)
- 0.2.75 〜 0.2.76 を取り込んだ: 上流 proxy の名前が引けるようになったときの Squid 再設定、`sgw check` が上流の欠落と資格情報の誤りを分けること (#457)、生成する上流の設定に `negative_dns_ttl` (#460)

## 0.3.0-alpha.1（2026-10-06）

### Enhancement

- `vX.Y.Z-pre` のタグは GHCR にその版のタグだけを出し、Release はプレリリースにする。`0.3` / `0` / `latest` は 0.2 系のまま (#326)
- `sgw update` が版を SemVer として比べる。`0.3.0-alpha.N` は `0.3.0` より前。0.2 の sgw にはプレリリースを勧めず、プレリリースの sgw には最新の版を勧める (#327)
- GitHub を forge relay のインタフェースの裏に置き、gateway に組み込んだ。検査と認可は gateway、上流への呼び出しは relay が受け持つ。挙動は変わらない (#332)
- `relay.sidecars.github` で、エージェントの API 呼び出しを `sekimore-github` サイドカー（gateway と同じイメージ、Unix ソケット経由）に通す。git と運用者のコマンドは gateway に残る。雛形の relay オーバーレイに含む (#333)
- コマンドサイドカー: 別の名前のサイドカーは、独自の資源、秘密ストアから渡す認証情報、コマンドを持つ。gateway は権限と引数を検査してから `POST /command` を呼ぶ (#367)
- `GET /relays` が各 relay とそのコマンドを返す。`sgw-agent setup` がそれを保存し、サイドカーのガイドをスキルファイルに足す。`sgw-agent <sidecar> <words>` でコマンドサイドカーのコマンドを実行する (#368)
- `docs/sidecar-protocol.md` にコマンドサイドカーのプロトコルを書いた。`examples/sidecar-template` は標準ライブラリだけの Python で動くサイドカー (#369)

## 0.2.89（2026-12-02）

### Enhancement

- `issue list` と `pr list` が担当者を示す（テキストの行に `assignees: a, b`、担当者のいない項目には何も足さない。`--json` では `assignees`） (#646)
- ドキュメント: README と UPGRADING に、0.3.0 が出たことと、このブランチが 0.2 系列であることを書いた。RELEASING に 2 系列の運用を書いた (#642)

## 0.2.88（2026-12-01）

### Fix

- `sgw update` は、プロジェクトの系列を下げない。何もインストールする前に断り、戻る手順を示す（これまでは `sgw` を入れ替えてから失敗した） (#637)
- 0.2 の `sgw` が、0.3 のプロジェクトの pin を読める（「not pinned to an X.Y.Z tag」と断っていた） (#637)
- `sgw recreate` は、プロジェクトの compose ファイルがもう定義していないサービスのコンテナを取り除く。0.2 に戻した後に残る 0.3 のサイドカーなど (#637)
- 文言: バージョン表の列、古い対象を古いと表示、系列をまたいでも名前が変わらないコマンドの一覧（help） (#637)

### Enhancement

- 別の系列に移るとき、プレビューは、この `sgw` が示せないもの（もう一方の系列のファイル一覧と UPGRADING の節）と読む場所を伝える。`sgw update --notes --since X.Y.Z` は、その版からの節を出す (#637)

## 0.2.87（2026-12-01）

### Security

- Web UI は、データ由来の値（DNS クエリ名＝dev のクライアントが決める、解決されたアドレス、設定値）をエスケープせずにページへ入れていた。dev のクライアントが運用者の画面にマークアップとスクリプトを入れられた。更新すること (#613)
- すべての値をエスケープし、インラインのハンドラをなくし、Content-Security-Policy と `nosniff`・no-referrer のヘッダ付きで配信する。Web UI は読み取り専用で、状態を変えるエンドポイントはない (#613)
- プロキシの follower は、ノーブレークスペース（U+00A0）を含む URL を丸ごと記録する（行の `url` がそこで切れていた）。ダッシュボードは制御文字と双方向制御文字をエスケープして見えるように表示する (#610)
- russh 0.65.2 -> 0.65.4。0.65.3 と 0.65.4 で直された脆弱性のため（GHSA-xm3f-jwj9-3x8m、GHSA-7qgr-cjxw-6vjf） (#570)

### Fix

- Linux のホストで、セルフアップデートの後に `sgw update` をやり直すと失敗した。置き換えられたバイナリのパスが「... (deleted)」と読めたため (#620)
- 古い系列のリリースが `latest` や `X.Y` タグを戻すことはなく、プレリリースはどれも取らない。決めるのは `scripts/release-tags.sh` で、Release の公開時に `Latest Release` ワークフローが動く (#609)
- `scripts/release-tags.sh` は、プレリリースでも入力を最後まで読む。書き手が SIGPIPE で打ち切られない (#617)

### Enhancement

- `sgw update` はプロジェクト自身の系列（0.2.x）に留まる。新しい系列は取らず、コマンド（`sgw update --to 0.3`）つきで知らせる。`--to X.Y` と `--to X.Y.Z[-pre]` で選べる。`sgw self-update` も自分の系列に留まる (#620)
- 0.3.0 が出る前に 0.2.87 にすること。これより古い `sgw` は、系列にかかわらず最新のリリースに移る (#620)

## 0.2.86（2026-11-30）

### Security

- Squid が書く行はすべて `proxy_logs` の行になる。クライアントは、デコードできないバイト、既知の一覧にない結果、壊れた行で、自分のリクエストをログ DB から外せた。そうした行は新しい `note` 列に印が付き、一覧にない結果は `unknown` と表示される (#592)

### Fix

- proxy ログの follower は、open や read が失敗しても終わらず、やり直す。以前は gateway を再起動するまで止まっていた (#592)

## 0.2.85（2026-11-30）

### Security

- `pr merge` は pull request を調べ、base が `repos[].bases` に合わないものを拒否する。以前は pull request について何も確かめず、`bases` はマージを制限していなかった。エージェントがマージするブランチは `bases` に足すこと (#572)
- `pr merge` は、head が `push` の外にあるか fork にある pull request も、`repos[].merge_any_head` が true でない限り拒否する。自分で開いていない pull request をマージさせるなら設定する。マージは検査した head コミットに固定される (#572)
- curve25519-dalek 5.0.0 -> 5.1.0。RUSTSEC-2026-0620 のため (#575)

### Fix

- fork の pull request への `pr merge --delete-branch` が、同名のこのリポジトリ自身のブランチを消していた。head が同じリポジトリにあるときだけ消す (#572)
- `sgw-agent`、`sekimore-relay`、`sgw` の一覧コマンドは、読み手が先に終わっても（`... | head`）"Broken pipe" でパニックせず、静かに終わる (#574)

## 0.2.84（2026-11-29）

### Security

- 生成した `squid.conf` は、`resolve_allow_cidrs` の範囲や gateway 自身のネットワークにあるアドレスへのリクエストを、名前が `allow_domains` にあるかどうかにかかわらず、またアドレス直指定でも許可していた。この例外はアドレスの拒否を外すだけにした (#559)
- 影響を受けるのは、proxy を有効にしたすべての gateway（gateway 自身のネットワーク上のホストへ）と、`resolve_allow_cidrs` を使うプロジェクト（その範囲のホストへ）。更新すること (#559)
- `http_access allow allowed_destinations` を自分で書いたプロジェクトのテンプレートは拒否され、ログにその行が示される (#559)

### Fix

- 雛形から作ったプロジェクトは Squid のテンプレートを `/etc/squid/templates/` にマウントするが、gateway はそこを読まず、Squid がすべてのリクエストを拒否していた。`/etc/squid/squid.conf.template` が無いとき、gateway はこのパスも読む (#561)
- `sgw verify` が、Squid が生成した設定で動いているかを確かめる (#561)

## 0.2.83（2026-11-29）

### Security

- 起動時の seeding が、`allow_domains` にあって block、ignore、`deny` ハンドラのいずれかにも当たる名前を許可していた。DNS は拒んでも、そのアドレスは reload まで allow ipset に残った。DNS サーバー自身の判定を使うようにした (#550)
- 影響を受けるのは、許可した名前が `block_domains`（完全一致またはワイルドカード）、`ignore_domains`、`deny` ハンドラにも当たる設定。更新すること。それまでは reload するか、その名前を `allow_domains` から外せば消える (#550)

### Enhancement

- `repos[].bases` の項目に glob を書ける。`push` や `tags` と同じ照合 (`bases: [main, "feat/*"]`)。`*` や `?` のない項目は従来どおりで、glob に合うブランチへ push する権利は生じない (#552)
- `bases` が空でないとき、`refs/pr/<branch>` は glob の有無にかかわらず従来どおり拒否される (#552)

## 0.2.82（2026-11-29）

### Enhancement

- gateway イメージは `uv`、`pip`、`dig`、`nslookup` を持たない。uv はイメージのビルド中だけ使い、`bind9-dnsutils` は入れない。arm64 の圧縮サイズは約 122MB -> 101MB。`sgw shell` では `dig` の代わりに `getent hosts` が同じことを答える (#543)

## 0.2.81（2026-11-29）

### Security

- reload が `resolve_deny_cidrs`、`resolve_allow_cidrs`、`proxy.direct_egress` を反映する。これまでは再起動まで古いままで、前の 2 つは何も言わなかった。更新すること (#532)
- reload が、いま拒否される範囲のアドレスで許可した名前の許可を取り下げ、範囲が変わったら DNS キャッシュを空にする (#532)
- reload が反映できないキーは、キー名をログに出し、古い値をすべての箇所で保つ。各部分と実行中の設定が食い違わない (#532)
- 0.2.79 の訂正: 0.2.79 は「`direct_egress: deny` への切り替え後、reload がすべての許可を取り下げる」と書いたが、実際は取り下げなかった。reload が切り替えを DNS に渡していなかったため、この版まで何も取り下げられなかった (#532)
- 上流 proxy の資格情報の hold は、資格情報が `{key}` 参照で、ストアが locked または使えないときも保たれる。これまでは外れて、資格情報なしで上流へ出ていた (#535)
- ストアにある上流 proxy の資格情報が使えないとき、約 5 秒後の最初の確認ではなく、起動時から hold する (#535)
- 上流 proxy のユーザー名とパスワードは、エスケープして Squid の設定に書く。どのパスワードも変わらず上流に届き、設定を書き換えることもない (#535)
- Squid のエラー出力は、ログに出す前にマスクする。Squid の "Bungled" メッセージは、パスワードを含む行を引用する (#535)

## 0.2.80（2026-11-29）

### Enhancement

- gateway イメージは `docker.io` の代わりに `docker-cli` を入れ、Recommends も入れない。パッケージ 90 個減、展開後 646MB -> 308MB。`sgw shell` から `git`、Docker エンジン、Debian の `python3`、`less` は消える (#525)

## 0.2.79（2026-11-28）

### Security

- `allowed_ports` が空（既定）のとき、設定の reload で allow_domains から外した名前が、再起動まで許可されたままだった。`remove_domain` が `setup_domain` の足したルールを消すようにした。更新すること。再起動でも解消する (#512)
- reload のあと、DNS がもう許可しない名前の許可をすべて取り下げる。外したワイルドカード配下の名前、新たに block した名前、relay に移した名前、`direct_egress: deny` に切り替えたときの全名前 (#512)
- フィルタ表の flush、INPUT/FORWARD の DROP ポリシー、`block_ips` ルールの挿入のいずれかに失敗したら、gateway は起動を拒み（exit 1）、そのまま動かない (#515)

### Fix

- proxy のログ追尾は、UTF-8 でない行を数えて読み飛ばし、止まらない。proxy のリクエストが引き続きログのデータベースと Web UI に届く (#515)

## 0.2.78（2026-11-27）

### Security

- url 2.5.8 -> 2.5.9、form_urlencoded 1.2.2 -> 1.2.3。RUSTSEC-2026-0592 への対応 (#487)

## 0.2.77（2026-11-17）

### Security

- dnspython 2.9.0 -> 2.9.2、opentelemetry-api 1.45.1 -> 1.45.2、certifi 2026.7.22 -> 2026.10.23。CVE-2026-128089、CVE-2026-126360、GHSA-6q48-6c7w-9gw2 への対応 (#475)
- quinn-proto 0.11.18 -> 0.11.19、quinn-udp 0.5.15 -> 0.5.16、russh 0.63.3 -> 0.65.2、rusqlite 0.40 -> 0.41（libsqlite3-sys 0.39.1）、rustix 1.1.5 -> 1.1.6、pageant 0.2.3 -> 0.2.5。RUSTSEC-2026-0523、-0524、-0538、-0495、-0459、-0486 への対応 (#475)

## 0.2.76（2026-10-28）

### Fix

- 0.2.75 の `negative_dns_ttl`（5 秒）を、生成する上流 proxy の設定と一緒に出す。自前の Squid 雛形をマウントしているプロジェクトにも効く (#460)

## 0.2.75（2026-10-28）

### Security

- crypto-bigint 0.7.5 -> 0.7.10、ctutils 0.4.2 -> 0.4.6。RUSTSEC-2026-0387 と -0385 への対応 (#457)

### Fix

- gateway は、上流 proxy の名前が引けるようになったとき、または Squid 自身の名前解決が失敗していて今は引けるときに、Squid を再設定する。VPN が切れている間に名前を引くと、Squid は restart まで 500 を返し続けていた (#457)
- `sgw check` は、使える上流 proxy が無い Squid（500 `ERR_CANNOT_FORWARD`）を資格情報の誤りと分けて `sgw restart` を案内する。restart の直後は Squid が listen するまで最大 10 秒待つ (#457)

## 0.2.74（2026-10-21）

### Fix

- sgw はプロジェクトを `MISE_PROJECT_ROOT` から取らなくなった。古い sgw で開いた VS Code が、その端末にこの値を渡していたため、sgw が別のプロジェクトを操作していた (#446)
- devcontainer の雛形は、言語を `installs-default` ではなく `/opt/mise` に入れる（rust は rustup 経由で `/opt/rustup` と `/opt/cargo`）。既存のプロジェクトは何も変えなくてよい (#447)

## 0.2.73（2026-10-21）

### Fix

- mise を 2026.10.17 に上げた。base イメージは sudo で動く root にも、同じ mise のシステムディレクトリ（`/opt/mise`）を sudoers の env_file で渡す。mise 2026.10.8 以降でも `mise use -g` が動く (#441)

## 0.2.72（2026-10-21）

### Security

- rustls 0.23.45 -> 0.23.46、rustls-webpki 0.103.15 -> 0.103.16。RUSTSEC-2026-0346・-0347・-0348・-0349・-0382 への対応 (#431)

### Fix

- `sgw` が他のプロジェクトのコンテナを自分のものとして取らない。このプロジェクトの gateway が止まり、別プロジェクトの gateway だけが動いているとき、`sgw open` がそちらの store を報告し、`sgw unlock` / `lock` がそちらに作用していた (#430)
- `sgw open` が VS Code を `MISE_PROJECT_ROOT` と `SGW_CLI` なしで起動する。VS Code の端末が、`sgw open` を実行したプロジェクトに対して `sgw` を動かすことがなくなる (#420)
- `vscode.sh` が Docker Desktop の再起動ではなく、終了して起動し直すよう案内する。Restart ではアプリのプロセスが残り、launchd の `SSH_AUTH_SOCK` を読み直さない (#418)
- mise を固定した（2026.10.6。GitHub のリリースから sha256 を確かめて入れる）。2026.10.17 でイメージのビルドが壊れた (#437)

### Enhancement

- `project list` が各項目を `owner/repo#N` で表示する。help とエージェント向けガイドに、`--all` は `--first` を取らないこと、`--after` は `--all` と併用できること、新しい項目は遅れて出ることがあることを書いた (#428)
- イメージを Python 3.14 に移した。Debian の snapshot は 20261020 (#434)
- 依存の更新: cargo グループ（tokio、hyper、serde_json、libc 0.2.191、zeroize、tokio-rustls、rustls-native-certs）、sha2、python・python-dev グループ、actions グループ (#432)

## 0.2.71（2026-10-09）

### Fix

- base イメージから Claude Code・Codex・Anthropic の skills を外した。雛形の Dockerfile が base の `sgw-install-ai` でダウンロードし、`sgw update --apply` がその行を足す（UPGRADING） (#406)
- `sgw-post-start` が起動のたびに、`sgw-install-ai` が `/etc/skel/.claude/skills/` に置いた skills を `~/.claude/skills/` に複製する。これで Claude Code から見える (#408)

## 0.2.70（2026-10-08）

### Fix

- `sgw open` が VS Code を `BUILDX_BAKE_ENTITLEMENTS_FS=0` 付きで起動する。buildx 0.37.2 が devcontainer CLI の `$TMPDIR` 下の `Dockerfile-with-features` の読み取りを拒み、dev コンテナのビルドが止まっていた（docker/compose#14285）。docker/compose#14286 が出たら外す (#402)

## 0.2.69（2026-10-07）

### Security

- 雛形の devcontainer.json が、Docker の資格情報ヘルパー（ホストのレジストリのログイン）、Git の資格情報ヘルパー、VS Code の GitHub サインインによる Git への応答を止める。`sgw verify` は dev から資格情報ヘルパーに届くと警告し、/tmp に転送された ssh-agent のソケットがあると失敗する (#395)

### Fix

- base が利用者の `~/.local/share/mise/installs` と `shims` を作るので、mise-store ボリュームをマウントしても `~/.local/share/mise` が root のものにならず `mise reshim` が失敗しない（base 0.2.67〜0.2.68）。post-create は reshim の失敗で止まらない (#394)
- `sgw update` が sgw 自身より新しいリリースを最新として表示し、`sgw update --apply` が先に sgw を上げると伝える (#396)

## 0.2.68（2026-10-07）

### Enhancement

- ビルド済みの言語イメージ: `lang/Dockerfile` が PHP 8.3 と Python 2.7 を `/opt/mise` に入れ、`ghcr.io/amakata/sgw-lang-<lang>:<version>-<revision>-bookworm` として作る。下流のイメージとしてネットワークなしで検査する。docs/languages.md を追加 (#383)
- 言語イメージ: PHP 8.3.33。Debian 式のリビジョン（`8.3.33-1-bookworm`）。`lang/plan.py` はレジストリに無いものだけをビルドする (#384)
- 言語イメージが、追従する系列（php 8.3）のパッチリリースに毎日追従する (#385)
- `sgw update`: プロジェクトの Dockerfile の `sgw-lang-*` タグについて、追従する系列内の新しい版を表示し、`--apply` で書き込む (#386)

## 0.2.67（2026-10-07）

### Enhancement

- base: root 所有で読み取り専用の system mise ディレクトリ（`MISE_SYSTEM_DATA_DIR=/opt/mise`）を置き、その shims を利用者のものの後ろで PATH に入れた。codex はそこに固定した node 24.21.0 で `/usr/local/bin/codex` から動く。利用者の既定の node は `lts` でなく 24.21.0。docs/languages.md を追加 (#379)
- `sgw verify`: `codex` が mise-store ボリュームの古いコピーを指すとき警告し、それを消すコマンドを示す (#380)

## 0.2.66（2026-10-06）

### Fix

- `sgw check`: `proxy:` と `reach:` を他の状態の行と同じく `state:` の下に字下げした。人ごとの値が missing / locked / unavailable なら赤で、`check` は exit 1 で終わり `sgw verify` が警告する。`ssh options:` / `values:` の見出しを翻訳した (#372)

## 0.2.65（2026-10-05）

### Enhancement

- `restart` / `recreate` / `update --apply` の後と、ストアが要るコマンドの前に、`sgw` が locked のストアをキーチェーンから開く。無ければこの端末で尋ね、それも無ければ `sgw unlock` を促す。`--no-unlock` / `SGW_NO_AUTO_UNLOCK` で省ける (#363)

## 0.2.64（2026-10-04）

### Enhancement

- `relay.project.boards[].comment` で、ボードに用途を 1 行で書ける。`whoami` はボードの行の末尾にそれを出す。改行を含むコメントは読み込み時に拒否する (#351)
- `whoami` が、読み書きできるリポジトリについて既定から外れた規則を示す。タグ（署名が要るか）、`merge --delete-branch` の許可、削除、force push、ヘッダより弱い署名モード、`on_exists: update`。既定のままの規則は何も出さない (#353)
- `sekimore-relay config` / `sgw config` で、設定を解決した結果をネットワークを使わずに出す。`check` は状態だけを出し、赤の状態があれば exit 1 で終わる。`sgw verify` は通った項目を 1 行で出す (#356)

## 0.2.63（2026-10-03）

### Fix

- `project list` が 100 件を超えるボードの続きを読める。`--after <カーソル>` でページの続きから、`--all` で全ページを読み、続きがあれば一覧の後に示す。`--first` に 100 を超える値を渡すと、黙って 20 件にせずエラーにする (#346)

### Enhancement

- `issue check` / `pr check --match "文言"` で、本文や誰のコメントでもチェックボックスを 1 つ入れる・外す。新しい権限 `issue:check` / `pr:check` の下で、関所はその印だけを書き戻す。`issue tasks` / `pr tasks` でチェックボックスを一覧する (#347)

## 0.2.62（2026-10-01）

### Fix

- Linux の Docker で、dev のユーザーが再びホストのユーザーの UID/GID になる。base イメージの `dialout` が GID 20（Mac の `staff`）を使っていて、Dev Containers の `updateRemoteUserUID` が止まっていたので、別の GID に移した (#340)
- dev のユーザーが UID 1000 でなくなっても、署名用ソケットは `signing_key.socket_uid` を設定しない限り `sgw-agent setup` が伝える uid に合わせ、`sgw-post-start` が named volume をそのユーザーに渡す (#340)
- テンプレートの `config.sample.yml` で、Claude Code が Claude アカウントでログインでき、Codex が ChatGPT のプランで動く。`storage.googleapis.com` は送信上限つきで関所を通す (#341)

### Enhancement

- `ssh_options` に `ProxyJump={bastion}` と書ける。値は各自が `sgw var set bastion` で秘密ストアに入れるので、共有の config.yml に誰かのアカウントを書かずに済む。`{name}` にできるのはオプションの値だけ (#335)
- その値を扱う `sgw var set|get|list|delete`。`sgw login` は足りない値を聞き、`sgw check` は `set` / `missing` / `locked` を表示し、値は出さない (#335)
- 上流 proxy の資格情報も、この値 2 つ（`proxy_user` / `proxy_password`）になる。`upstream_proxy_username` / `_password` に `{key}` を書けば別のキーを使う。保存済みのものは解錠時に移る (#336)
- `sgw var set --secret` で入れた値は `sgw var get` で読み戻せない。proxy のパスワードは常にこの扱い (#337)

## 0.2.61（2026-09-30）

### Fix

- `sgw-agent setup` が起動のたびに `/etc/resolv.conf` と既定経路を書き直すように戻った。env ファイルに残った前回の `SEKIMORE_IP` を `--gateway` として受け取って飛ばしていたため、再起動した dev は Docker の 127.0.0.11 のままになり、`sgw refresh` / `sgw recreate` でも直らなかった (#320)
- `sgw login`（や logout）のあと、動いている関所がすぐ新しい上流トークンを使う。これまでは restart するか `upstream_token_cache_ttl`（既定 2 時間）が切れるまで古いトークンを使っていた (#322)

## 0.2.60（2026-09-30）

### Fix

- `sgw update` は `--force` の有無によらず `.devcontainer/config/config.yml` を書かなくなった。雛形は隣に置く `.devcontainer/config/config.sample.yml` で、次の `sgw update --apply` が書き、以後最新に保つ (#318)
- `sgw.toml` が、その実行で書いたばかりのファイルを「無い」として記録から落とさなくなった。最新にした直後のプロジェクトが 1 版古く読めることがなくなった (#318)

## 0.2.59（2026-09-29）

### Fix

- `SEKIMORE_PROJECT` を設定していないプロジェクトが、AI の署名鍵をサンプルの名前で登録しなくなった。雛形の既定値が `sgw-sample` ではなく空になった。この変数は引き続き任意 (#312)

### Enhancement

- `pr resolve` / `pr unresolve` がレビューのやり取りを解決済みにする（および未解決に戻す）。新しい権限キー `pr:resolve` が要る。`pr comments` は各やり取りの thread id を表示し、解決済みのものに印を付ける (#314)
- `pr review --comment` が `path:start-end:body` を受け取る。指摘を最後の 1 行に紐付けず、行の範囲に付けられる (#313)
- 101 件目以降のレビューのやり取りを cursor をたどって読む（最大 1000 件）。長いレビューのやり取りも解決済みにできる。1 ページに収まる PR は従来どおり 1 回の要求で済む (#315)

## 0.2.58（2026-09-28）

### Fix

- 雛形の `post-create.sh` のガードが、関所の signing agent を運用者の転送された鍵と取り違えなくなった。`ssh-add -l` が `SEKIMORE_SIGNING_KEY` 以外の鍵を列挙したときだけ止まるので、正しく構成したコンテナで `postStartCommand` が exit 1 で落ちなくなった (#308)
- 同じガードは、agent の env ファイルが無いときも `post-create.sh` を黙って止めない (#308)

## 0.2.57（2026-09-28）

### Fix

- `SSH_AUTH_SOCK` がディレクトリを指すとき、起動時に環境変数そのものを中の `agent.sock` に解決する。踏み台（ProxyJump）越しの `keyscan` / `login` が関所と同じ agent を見るようになり、`check` はディレクトリを指していたことを言う (#305)
- `sgw update --apply` は、雛形の変更が版の pin だけ（`--apply` が書き換えるもの）のとき、編集済みの Dockerfile / compose の隣に `.sgw-new` を置かなくなった (#300)

### Enhancement

- CI: `cargo audit` はキャッシュした cargo-audit で走り（204 秒 → 22 秒）、base イメージは multi-arch の manifest を待たず自分のアーキの gateway digest から build する（リリースが約 45 秒短縮） (#299)
- 依存: Rust の 34 crate と Python の 6 パッケージを最新の patch / minor に更新 (#303)

## 0.2.56（2026-09-28）

### Enhancement

- `sgw self-update` が動いている `sgw` を Release のバイナリに入れ替える（このマシン向けの asset、sha256 を照合、隣に書いて rename）。`sgw update --apply` は新しい版があれば先にこれを行い、新しいバイナリで自分を実行し直す (#294)

## 0.2.55（2026-09-28）

### Security

- 関所は fast-forward にならない push（rebase、reset、push 済みコミットの amend）を `force_push` が許可しない限り拒否する。判定はパックと上流への compare で行い、拒否文は ref 名と抜け道を言う (#289)

### Enhancement

- `relay.project.boards` のボードに上流を書ける（`upstream: ghe.example.com`）。`--repo` が何を指していてもその上流で解決・呼び出しされ、`whoami` がどこのボードか言い、ガイドがフィールド種別ごとの `--value` と content id の取り方を示す (#291)
- Claude Code の skill は `~/.claude/skills/sgw-agent` になった。`sgw-agent setup` は旧名 `sekimore-relay` のものが自分の書いたものなら消す (#287)
- README: 仕組みを 5 行で、dev コンテナで `sgw-agent` を試す 8 段目、精度を上げた Get started、Settings と Commands の分離、使い方ガイドの自動配置の説明 (#283)

## 0.2.54（2026-09-28）

### Security

- 上流プロキシの資格情報が秘密ストアにあってストアが locked の間、Squid は上流の 407 を中継せず、全要求を `sgw unlock` を示す 503 で止める。407 は VS Code がプロキシのパスワードを人に聞くダイアログになっていた (#275)
- `sgw verify` の HTTPS の項目が Squid 自身の応答と上流の応答を区別し（`X-Squid-Error`）、`sekimore-relay check` の `reach:` はストアが locked ならそう言う (#275)

### Fix

- `sgw-agent setup` は gateway を `SEKIMORE_GATEWAY_WAIT` 秒（既定 90）待つ。3 回で諦めなくなり、居ないときは対処を言う。`sgw recreate` は起動中の dev コンテナを新しい gateway に向け直す (#274)
- `sgw verify` に `dev: /etc/resolv.conf names the gateway` が加わり、Docker の DNS のまま残った dev コンテナを、それが壊す項目より先に名指しする (#274)
- `sgw proxy-credential set` はユーザー名を打ったまま表示し、表示できる ASCII 以外を拒む。資格情報の `%` は Squid の `login=` 向けにエスケープする (#271)

### Enhancement

- `relay.project.boards` の各ボードに `permissions` の差分を付けられる（`project:*` のみ）。指定したボードが最後に判定し、拒否はボード名を含む。`check` と `whoami` がボードごとの実効権限を出す (#277)
- Linux ホストを Remote-SSH で使う: `SEKIMORE_AGENT_SOCK` に Mac の agent を転送するディレクトリを書ける。`sgw verify` がソケットと、VS Code サーバが `SSH_AUTH_SOCK` を持たないことを確かめる。手順は `docs/remote-ssh.md` (#272)

## 0.2.53（2026-09-27）

### Fix

- `sgw update` が移行後も毎回 `mise.toml` を挙げなくなった。旧雛形のコメントにある `.devcontainer/sgw/` は include ではないので、移行と同じく `includes` と `SGW` の行を読む (#268)
- `sgw verify` の上流プロキシの項目が、設定済みの gateway でも必ず SKIP になっていた。URL は `/api/config` の `proxy` の下から読む。`proxy.enabled` が false なら理由を添えて SKIP する (#269)

### Enhancement

- `sgw open` の報告は 3 行を 1 回だけ出す。シェルのソケット、rc ファイル、アプリのパス、プロセスは `--check` で見る。gateway が起動していれば秘密ストアをこの端末で解錠し、次の手順は番号付きで示す (#267)

## 0.2.52（2026-09-26）

### Enhancement

- mise の層が無くなった。`sgw init` はプロジェクトのファイルと `sgw.toml`（書き出した雛形ファイルそれぞれの sha を記録する）を書き、`.devcontainer/sgw/` と `mise.toml` は書かなくなった (#263)
- `sgw update` は、あなたが編集したファイルと新しい版が変えるファイルを見分け、両方に当たるときは隣に `.sgw-new` を置く。mise 時代のプロジェクトも移行し、`.devcontainer/sgw/` を消して `mise.toml` から include を取り除く (#263)
- `--sync` が無くなり、`base/share/sgw/` と gateway のタスクファイルも無くなった (#263)
- 移行は、`postStartCommand` が消えた `post-start.sh` を指したままのとき `sgw-post-start` に向ける (#264)
- プロジェクトの雛形は `relay/templates/devcontainer/` に置く。その案内は `docs/template.md` (#265)

## 0.2.51（2026-09-26）

### Enhancement

- `sgw-agent setup`: agent-setup.sh を Rust に移した。connect スキャンまたは `--gateway` で見つける gateway、プロキシ環境変数、鍵、`/whoami` が通る限り保つトークン、env ファイル、known_hosts、git の署名設定、エージェント向けガイド (#261)
- `sgw-post-start`: dev コンテナの起動が base イメージの中の 1 行になった。`sudo -E sgw-agent setup`、`docker-init.sh`、プロジェクトの `post-create.sh` を順に実行する。`postStartCommand` は `sgw-post-start` になり、配布する `post-start.sh` はこれに引き継ぐ (#261)
- `sgw update` がこの 1 行を知らせ、`sgw verify` がこれを受け入れる。base イメージは `agent-setup.sh` を取り込まなくなった (#261)

## 0.2.50（2026-09-26）

### Enhancement

- sgw-agent が dev コンテナでの AI のコマンドになった。sekimore-relay agent に、sekimore シェルラッパーがやっていた env ファイルの読み込みとトークンの更新を足した 1 つのバイナリ。base イメージがこれを載せ、`sekimore` はこれを exec するエイリアスとして残る (#259)

## 0.2.49（2026-09-26）

### Fix

- `release edit` が draft の Release を見つけられるようにした。タグ引きは公開済みの Release しか返さないので、404 のときは Release 一覧に切り替える。workflow が作った draft は一覧には出る (#249)

### Enhancement

- sgw のコマンドを store / github / token / gw / dev のグループに分け、`--help` はグループごとに並べる。平らな名前は短縮形として残る。relay が出すヒントも mise のタスクではなく `sgw unlock` などを指す (#256)
- sgw down が dev コンテナも含めてスタック全体を `--remove-orphans` で落とす。何も動いていないときは `<folder>_devcontainer` と名指しする。「network … already exists」からの出口 (#250)
- sgw update が、gateway サービスの docker-compose.yml に `pid: host` が無いことを知らせる (#255)
- sgw open が出すヒントが mise のタスクではなく sgw のコマンドを指す (#253)
- README を読む人のために書き直した。7 手順で始める、設定とコマンド、Optional の節。base/README はイメージが抱えているものを書く (#248)
- gateway、relay、base、sgw で変更履歴を 1 つにした (#254)
- CI: 各 workflow は自分が読むファイルのときだけ走る。シェルのテストは base-tests.yml が持つ (#252)

## 0.2.48（2026-09-26）

### Enhancement

- sgw init: バイナリに埋め込んだプロジェクトの雛形を書き出す。sgw update はその雛形からプロジェクトを最新に保つ（旧 upgrade.sh。もうタグから取ってこない） (#241)
- README: sgw で始める手順、config.yml の各設定が何をするか、どの sgw コマンドが何をするか、DevContainer が立ち上がらないときに何が起きているか (#243)
- macOS arm64 と Linux 向けの sgw バイナリが再び Release に載る。クレートが macOS でコンパイルできるようになり（O_PATH は Linux だけのもの）、CI が pull request ごとにそのビルドを確認する (#244)
- README: プロキシのパスワードの行を Get started の下ではなくプロキシの設定のところに移した (#245)

## 0.2.47（2026-09-26）

### Enhancement

- ホスト側の運用者の道具 sgw を relay クレートの 2 つめのバイナリとして足した。gw:* / relay:* / dev:* の各タスクをサブコマンドにし、端末はホスト側で判断し、パスフレーズは stdin からだけ受け取る (#238)
- sgw verify: 受け入れ確認を Rust で書いた。各項目が経路台帳のどの行を見ているか、どの対象に当てはまるかを示す (#240)
- リリース成果物: macOS arm64 と Linux x86_64 / arm64 の sgw を install.sh と一緒に、タグの workflow が draft の Release に添える (#239)

## 0.2.46（2026-09-26）

### Enhancement

- リポジトリを 1 つに: sgw-devcontainer-base は `base/` に入り、そのイメージは同じタグから、この版番号で作って公開する。`UPGRADING.md` と `RELEASING.md` は最上位に置く (#236)
- `tests/unit/test_base_versions.py` が `base/` 配下に書かれた版をすべて `pyproject.toml` の版に揃える。base 側の版を対にする 4 本のテストと「take」の手順は無くなった (#236)
- `base/` も他と同じ Apache-2.0 にした。独立リポジトリのときは MIT だった (#236)

## 0.2.45（2026-09-25）

### Enhancement

- relay: login が device flow の前に必要なホスト鍵（まず踏み台、次にそれ越しの上流）を取り、保存できなかったときは非ゼロで終了するようにした。yes/no はバイト列として読み、その文字で判定する (#230)
- `gw:login` と `gw:logout` を `gw:unlock` と同じく `sgw.sh gw-tty` 上の `raw = true` のタスクにした。端末が無いと、答えが文字でないバイト列として届いていた (#230)
- relay: 接続を記録する監査の各行が `docs/paths.yml` の `edge=<id>` を持つようにした。`paths::AUDIT_EVENTS` が組を並べ、経路台帳のテストが検査し、relay タブが id を表示する (#228)
- `relay/README` に、`keyscan` が fingerprint を表示してから保存する理由と、`login` が先に尋ねる理由を書いた (#230)

## 0.2.44（2026-09-25）

### Security

- ProxyJump の各ホップを上流の known_hosts で `StrictHostKeyChecking yes` として検証するようにした。強制する設定は生成した ssh_config に置き `-F` で渡す。OpenSSH は踏み台への ssh にもこれを渡すので、鍵の無い踏み台は keyscan の案内を出して閉じる方向で失敗する (#220)

### Enhancement

- 経路台帳 `docs/paths.yml` を足した。接続の各辺について、誰が名前を解決し、誰が相手を検証し、何を提示し、どこに記録が残るかを書く。`tests/unit/test_paths.py` がグラフとして検査し、id は `src/paths.py` と `relay/src/paths.rs` にある (#223)
- README からゲートウェイ単体の構成を消した。入口は dev コンテナである (#226)
- `keyscan` と `login` が、ProxyJump の踏み台の先にある上流のホスト鍵を踏み台経由で取るようにした。鍵の種類ごとに1接続。`login` は先に不足している踏み台の鍵を、fingerprint を見せて yes/no で取る (#221)

## 0.2.43（2026-09-25）

### Security

- `/api/config` の上流プロキシのパスワードを伏せた。`squid.config_text` が生成後の squid.conf を `login=<user>:<password>` ごと dev に返していた。今は `***`。更新後にパスワードを変えること (#218)
- `/api/domains` の認証の無い `POST` / `DELETE` のスタブを消した。何も変えないもので、呼ぶものも無かった (#218)

## 0.2.42（2026-09-25）

### Security

- dev の通信のうち上流プロキシを通るのは関所の handler 経路と明示プロキシのクライアントだけだった。`proxy.direct_egress: deny` を足し、`allow_domains` のアドレスをファイアウォールに入れず Squid だけを出口にできるようにした。既定の `allow` は起動時に WARN を出す (#215)

### Enhancement

- dev コンテナに `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` を渡すようにした。`GET /api/proxy-env` と agent-setup 経由で、`NO_PROXY` は `domain_handlers` と運用者の `proxy.no_proxy` から組み立てる (#215)
- 運用者向けコマンドのエラー行を端末では赤にした。`proxy-credential set` が出すストアの拒否文も同じ。エージェント向けのサブコマンドは素のまま (#214)

## 0.2.41（2026-09-25）

### Fix

- 上流プロキシが TLS のとき、関所の HTTPS を同じコンテナの Squid 経由にした。rustls に無い RSA 鍵交換しか出さないプロキシでも通る。Squid には `relay_localhost` の許可を、宛先の拒否より下、関所ドメインの拒否より上に入れる (#210)
- `store-status` を状態語 1 つに戻した。0.2.39 でその下に足した資格情報の行が、解錠済みのストアで `relay:verify` を落としていた (#209)

### Enhancement

- `check` が上流プロキシに実際に接続して経路と結果を出すようにした。`HandshakeFailure` のときはプロキシが出すべきものを言う。診断用に `openssl` CLI をイメージに入れた (#207)

## 0.2.40（2026-09-25）

### Enhancement

- 端末では `check` と `store-status` の状態語に色を付ける。ok は緑、locked / missing / none は赤、環境変数由来の資格情報は黄。`NO_COLOR` と `SEKIMORE_COLOR` で切り替えられる (#203)

## 0.2.39（2026-09-25）

### Fix

- `https://` の上流プロキシには CONNECT の前に TLS で接続するようにした。`upstream_proxy_tls: true` の背後にある関所経由の HTTPS ドメインが、`SSL_ERROR_SYSCALL` で落ちずに上流へ届く。Squid は以前から届いていた (#199)
- 上流プロキシの資格情報を秘密ストアから読み続けるようにした。`gw:unlock-auto` の後でも、後から `gw:proxy-credential set` した場合でも、`login=` が `squid.conf` に入る。解錠の瞬間の 1 回の読み取りに頼らない (#200)

### Enhancement

- 上流プロキシの資格情報の状態を `none` / `locked` / `set` / `config` / `unavailable` で `/api/config` とダッシュボードに出すようにした。次に打つコマンドも添える (#200)
- Relay タブの HTTPS の行に宛先を出すようにした。拒否した行の理由は `detail` にも写す (#198)
- dev の中から上流プロキシの経路を切り分ける手順を relay/README に書いた (#197)

## 0.2.38（2026-09-25）

### Security

- dev からホスト自身への通信を落とすようにした。DOCKER-USER の規則に加えて、ホストの INPUT に 2 行入れる。bridge 自身のアドレスは ping にも、他のコンテナが公開するポートにも、VM のサービスにも答えなくなった (#191)
- ホストが開いた接続への応答は通す。dev コンテナが公開するポートはこれまでどおり動く (#191)

## 0.2.37（2026-09-25）

### Security

- エージェントをホスト側で閉じ込めた。ホストの `DOCKER-USER` チェーンに FORWARD 規則を 2 行入れ、internal bridge から出られる先をゲートウェイだけにした。エージェントコンテナの root が Docker の NAT 経由でゲートウェイを迂回できなくなった (#189)
- 規則はゲートウェイ自身が `pid: host` と nsenter で入れて定期的に確かめる。タグは `sekimore:<project>`。`pid: host` が無ければ起動時にエラーを記録する (#189)
- `network.host_enforcement`（既定 on）で無効化できる。呼ばれていなかった `setup_host_firewall_rules` は削除した (#189)

## 0.2.36（2026-09-24）

### Security

- 許可した名前が指してよい宛先を検査するようにした。許可ドメインが link-local (IMDS)、ループバック、RFC1918、carrier-grade NAT とその IPv6 相当に解決したら拒否する。DNS・Squid・relay の 443 passthrough の3箇所すべてで効く (#178)
- DNS の答えが入る唯一の地点で判定するようにした。問い合わせ経路も TTL 更新もキャッシュも覆い、拒否した address はキャッシュに残らない (#178)
- IPv6 の形をした IPv4 (`::ffff:a.b.c.d`) をほどいて IPv4 として判定するようにした。`::ffff:169.254.169.254` が IPv4 で書いた一覧をすり抜けない (#178)
- `resolve_deny_cidrs` と `resolve_allow_cidrs` を足した。どちらも既定値があるので設定は要らない。`.lan` が解決する先なので、関所自身のネットワークは自動で例外になる (#178)

## 0.2.35（2026-09-24）

### Enhancement

- イメージに入るエージェントガイドに `pr files` と `pr diff` の説明を足した。どちらも既存の `pr:read` で PR の差分を読む (#173)

## 0.2.34（2026-09-24）

### Enhancement

- ダッシュボードの権限一覧に `pr:comment_update` `pr:comment_delete` `issue:comment_update` `issue:comment_delete` を出し、`config.sample.yml` に説明を足した (#174)

## 0.2.33（2026-09-24）

### Enhancement

- `config.sample.yml` に `ci:dispatch` の説明を足した。まだ動いたことのないワークフローを起動するので `ci:rerun` とは別 (#168)
- ダッシュボードの権限一覧に `ci:dispatch` を出す。何を許すか決める人に見えないと意味がないため (#168)
- `pr comments` がレビューと、そのとき出された行コメントをまとめて表示する。返信できるものには id が付く (#165)
- `pr reply --comment-id C` が行コメントにその場で返信する。権限は `pr:comment` (#165)
- `pr review --comment path:line:body` が差分の行に指摘を残せる。JSON で渡す `--comments-file` もある (#167)
- `pr create --draft` と `pr ready` / `pr draft`。誰かに見てもらう前に CI だけ回せる (#169)

## 0.2.32（2026-09-24）

### Enhancement

- `config.sample.yml` に `repos[].push` と新しい `project.branch` の説明を足した。push がどのブランチに着くかを決める設定 (#158)

## 0.2.31（2026-09-23）

### Fix

- mise がタスクの出力に接頭辞を付けるときも `gw:shell` がシェルを開く。`raw` にして `gw-tty` を通すようにし、端末から読むタスクには `raw = true` を CI が求める (#150)
- README の上流 proxy の資格情報の置き場所を、dev コンテナから読める `.env` から秘密ストア (`gw:proxy-credential`) に改めた (#152)
- `agent-setup.sh` が署名の設定を root 所有のファイルに書き、`~/.gitconfig` の最後で include する。Dev Containers 拡張がホストの `user.signingkey` を上書きしても署名が壊れない (#153)

## 0.2.30（2026-09-23）

### Fix

- `gw:keychain-set` が再び動く。mise が `${#stored}` をテンプレートのコメント開始と読んでタスクを拒否していた。タスク本文にテンプレート構文があれば CI が落ちるようにした (#147)
- `gateway.mise.*.toml` の冒頭の説明を、手でコピーする手順から `.devcontainer/sgw/` と `mise run upgrade:sync` に改めた (#147)
- 同じ pack 内の別のコミットに対するコミットの delta を適用するようにした。`signing: required` で署名つきコミット 2 つの push が通る。判定するのは適用した結果 (#144)
- 保持できないコミット (1 MiB 超、または pack あたり 64 MiB 超) に対する delta は引き続き拒否し、案内を `--no-thin` から `git -c pack.window=0 push` に改めた (#144)
- `whoami` が各 repo の行に、その repo の allow / deny がプロジェクトの権限に足すもの・外すものを `+x` / `-x` で示す (#146)

## 0.2.29（2026-09-21）

### Security

- `relay.signing_key` を設定すると、dev コンテナの commit を relay のフィルタ付き ssh-agent 経由で操作者自身の鍵で署名するようにした。`agent-setup.sh` は使い捨て署名鍵の生成をやめ、`SSH_AUTH_SOCK` をその socket に向ける (#136)
- `signing: required` の push で、持ち込む commit に署名の無いものがあれば拒否するようにした。delta で届く commit や pack に無い commit は上流 API で確かめ、分からなければ拒否に倒す (#137)

### Enhancement

- ホスト自身のシークレットストアからストアを解錠できるようにした。`gw:unlock-auto` が macOS Keychain / Secret Service / root 所有ファイルからパスフレーズを読み `unlock --stdin` に渡す (#135)
- その解錠を `gw:recreate` 自身が行うようにした。`SGW_NO_AUTO_UNLOCK=1` で施錠のままにできる (#135)
- パスフレーズをホストごとに一度保存する `gw:keychain-set` を足した (#135)
- `signing: required | optional | off` を案件 / 上流 / repo で設定できるようにした。既定は `optional`。`whoami` と書き出すガイドは `required` のときだけ言及する (#137)

## 0.2.28（2026-09-21）

### Enhancement

- Python の依存を lock から、マニフェストは bind mount で入れるようにした。依存レイヤには版を知るものが何も残らない。`uv pip install .` がプロジェクト自身の版付き dist-info を書き込んでいた (#131)
- Dependabot アラートを関所経由で読む・却下する。`security alerts` / `view` は `security:read`、`dismiss` / `reopen` は `security:dismiss`。トークンに `security_events` scope が要るので `gw:login` をやり直す (#133)

## 0.2.27（2026-09-21）

### Security

- 署名付き tag オブジェクトでないタグの push を拒否した。軽量タグ、署名なし、push に含まれないもの。見るのは署名の有無で正しさではない。`signed_tags: false` で案件・上流・repo 単位に外せる (#128)

### Fix

- `uv.lock` に対する `pip-audit` を PR ごとに走らせた。`ci:py-audit` は一度も動いておらず workflow にも無く、`cargo audit` だけがリポジトリ全体の顔になっていた (#123)

### Enhancement

- Dependabot で RustCrypto の crate をグループにした。次の世代はビルドできない 2 本組ではなく 1 本の PR で来る (#125)
- Dependabot の版上げを取り込んだ。actions/checkout 7、upload/download-artifact、setup-python 7 (#112)、cargo-zigbuild 0.23.4 (#106)、russh 0.63.3、clap 4.6.7 (#107)、getrandom 0.4 (#110)、base64 0.23 (#111)
- RustCrypto 0.11 世代に移った。sha2 0.11、hmac 0.13、aes-gcm 0.11、argon2 0.6。russh の 0.11 と並んで抱えていた 0.10 系のツリーが消えた (#129)

## 0.2.26（2026-09-21）

### Enhancement

- Python のバイトコードを一切持たず `PYTHONDONTWRITEBYTECODE=1` にした。`.pyc` はソースの mtime を含むので、それを持つレイヤはビルド毎にダイジェストが変わっていた。起動時に一度 360ms ほどかかる。#114 と、それが足した 3.5MB を取り消す (#121)

## 0.2.25（2026-09-21）

### Enhancement

- `uv pip install` に `--no-cache` を付けた。落とした wheel が全部イメージに入っていた。1,195 ファイル 44MB、二度とインストールしないコンテナに (#118)

## 0.2.24（2026-09-21）

### Fix

- バイトコードを、それをインストールした層でコンパイルするようにした。0.2.23 は最終層で全体を再コンパイルしており、全依存の `.pyc` の複製がそこに入っていた。その層は 294,752 → 10,668,514 バイトになっていた (#116)

## 0.2.23（2026-09-21）

### Enhancement

- apt が「ビルドした事実」を記録する7ファイル（machine-id 2つ、ログ4つ、キャッシュ1つ）を消した。160MB の層の 114 バイト差はこれが全部だった (#114)
- `.pyc` を `unchecked-hash` で作り直すようにした。ヘッダのソース mtime が、毎ビルド site-packages に新しい digest を与えていた (#114)

## 0.2.22（2026-09-21）

### Security

- 上流プロキシの資格情報を秘密ストアから読み、解錠後に Squid の設定を作り直すようにした。それまでは上流認証なしで動く (#105)
- `config.sample.yml` を訂正した。資格情報に環境変数を勧めていたが、ホストのシェルと `.devcontainer/.env` を区別していなかった。後者はエージェント自身の env_file (#105)

### Fix

- Dependabot の PR を `preview` の対象から外した。`permissions:` に何を書いても `GITHUB_TOKEN` が read-only なので、依存更新の PR が毎回「誰にも直せない赤」になる (#104)

### Enhancement

- Dependabot を actions / cargo / uv / docker / docker-compose に設定した。0.2.18 と 0.2.19 で入れた pin に、ようやく読み手ができた (#104)

## 0.2.21（2026-09-21）

### Fix

- Projects のボード解決を起動時から初回リクエスト時へ移した。解決には上流トークンが要り、0.2.19 以降それは施錠されたストアの中なので、全ボードがプロセスの寿命の間ずっと拒否されていた (#100)
- 解決できなかったボードを記憶しないようにした。再起動せずに解錠だけで直る (#100)
- 宣言済みだが解決できない、と言うようにした。以前は「未設定」と言い、既にある設定ファイルへ誘導していた (#100)

### Enhancement

- リリースのビルドキャッシュを廃止した。書き出しに 3m38s かかり、節約できるビルド 2m16s より長いうえ、#97 のとおり誰も読んでいなかった (#101)
- 層の timestamp を固定の epoch に正規化した。同じバイトに焼き直した層は digest が変わらないので、リリースのたびに同じ中身を 160MB 引き直さなくなる (#101)

## 0.2.20（2026-09-21）

### Enhancement

- gateway 自身の `gw:*` mise タスクをイメージに同梱した。各プロジェクトは自分の `mise.toml` に複製せず include する (#95)
- `gw:revoke` を追加した。`mise run gw -- revoke --label …` でしか届かなかった (#95)
- 運用サブコマンドに漏れなくタスクがあること、英日で同じ集合であること、`sgw.sh` に無い原始的な口を要求しないことを CI で検査するようにした (#95)

## 0.2.19（2026-09-21）

### Security

- Debian アーカイブを `snapshot.debian.org` の時刻に、全パッケージを版に固定した。`apt-get update` はその日に Debian が配っているものを取っていた (#93)
- `dnsutils` ではなく `bind9-dnsutils` を指定するようにした。trixie に実体は無く、仮想名には固定する版が無い (#93)
- 上流 API トークンを秘密ストアに封じた。0600 のファイルでは、volume の複製やバックアップが平文のまま持ち出す (#92)
- 上流が既に広告している `refs/tags/*` を動かす push を拒否するようにした。削除を拒否するのと同じ `delete` 権限の下 (#91)
- 施錠をトークンのキャッシュにも伝えるようにした。`lock` してもキャッシュ TTL の間は復号済みトークンが使えていた (#92)

### Fix

- `login` が device flow を始める前にストアが書けるか確かめるようにした。承認済みの認可を捨てなくなった (#92)
- 開けなかったストアを `Locked` として報告するのをやめた。パスフレーズでは解決しないのに解錠へ誘導していた (#92)

### Enhancement

- Debian スナップショットが90日より古くなったらビルドを落とすようにした。更新の間、security 更新はイメージに入らない (#93)
- 制御ソケットに `get` / `set` / `delete` / `list` を追加した。`not_found` と `locked` は文章ではなくコードで返す (#92)
- 0.2.18 以前の `upstream_token` ファイルを、最初に読んだときストアへ移して削除するようにした (#92)

## 0.2.18（2026-09-21）

### Security

- 全ての action を commit に、全てのベースイメージを digest に固定した。版はコメントとして残す (#87)
- 制御ソケットの読み込みを 8 MiB で打ち切るようにした。`import` が初めて小さくないリクエスト (#86)
- `prompt` が解放済みバッファにパスフレーズを残すのをやめ、リクエスト行も clear ではなく 0 埋めするようにした (#84)

### Fix

- パスフレーズの打ち間違いに、いま実行中の `mise run gw:unlock` ではなく、何が失敗したかを答えるようにした (#84)
- `prompt` を `TCSAFLUSH` にした。プロンプト表示前に打った字がパスフレーズに混ざらなくなった (#84)
- `passphrase` に違う旧パスフレーズを渡したとき「何も変えていない」と言うようにした (#84)

### Enhancement

- `test_supply_chain_pins.py` を追加した。後から浮いたタグを足すとエラーになる (#87)
- この変更履歴を relay のものから分けた。あちらが gateway 自身の変更も抱えていた (#88)
- README が版番号ではなく両方の変更履歴を指すようにした。書いてあった番号は7版ぶん古かった (#88)
- CLI と制御ソケットに `store-export` / `store-import` を追加した。0.2.17 はストアの `export` / `import` を実行する手段なしに出していた (#86)
- この changelog の全25リリースを、Security / Fix / Enhancement の下に1行ずつ、末尾に PR 番号を置く形に書き直した (#85)

## 0.2.17（2026-09-21）

### Security

- レコード集合を MAC で封じ、解錠時に検査するようにした。抜かれた・他ストアから継がれたレコードに気づける (#77)
- 全 PR で `pip-audit` を走らせ、Python 6 パッケージ 29 件の勧告を解消した (#80)

### Fix

- Python のテストジョブが自前のタイムアウト kill を成功として読むのをやめた。0.2.15 から落ち続けていたテストがあった (#80)
- `dashboard.html` に `pr:label` / `pr:assign` / `issue:update` を追加した (#80)

### Enhancement

- 秘密ストアの `export` / `import` を追加した。封じたまま、施錠中でもバックアップが取れる (#77)
- 無人解錠の `relay.store.unlock: file` / `env` を追加した。どちらもパスフレーズを保存するので起動時に警告する (#78)
- `COPY src/` を `uv pip install` の下へ移した。1行の編集で site-packages を作り直さなくなった (#79)

## 0.2.16（2026-09-21）

### Fix

- 制御ソケットに `init` を追加した。パスフレーズの無いストアに `mise run gw:unlock` で設定できる (#73)
- stdin が端末でないときの文言を「端末で実行せよ」から「パイプするな」に変えた (#73)

## 0.2.15（2026-09-21）

### Security

- 番号が PR を指すとき `issue` の書き込みに `pr:*` を要求するようにした。`pr:label` / `pr:assign` を新設 (#67)

### Fix

- 設定リロードを gateway のイベントループへ載せ、ファイアウォールの規則変更と交錯しないようにした (#66)
- `domain_handlers` が中継するドメインを `allow_domains` が覆っていない設定を、起動時に名指しで拒否するようにした (#65)

### Enhancement

- 秘密ストアを追加した。専用ファイルの SQLite、値ごとに AES-256-GCM、レコードの識別子を AAD に使う (#70)
- `unlock` / `lock` / `store-status` / `passphrase` を、relay の状態の隣の unix ソケット経由で追加した (#71)
- `project` 系に `--board 2` を追加した。`config.yml` と URL が既に使っている番号 (#64)
- `project list` が各 item のフィールド値を返すようにした。`update-item` で書いた値を読み戻せる (#64)
- `issue update --number N [--title …] [--body …]` を新しい `issue:update` の下に追加した (#69)
- PR と `main` への push で `:pr-<n>` / `:main` の arm64 イメージを作るようにした。版を消費せず試せる (#63)

## 0.2.14（2026-09-18）

### Fix

- リロードを跨いで `allow_ips` / `block_ips` を保つようにした。ipset が `allow_domains` だけから作り直されていた (#56)
- 古い状態を流す前に Squid の設定を生成するようにした。生成に失敗して両方失うことがなくなった (#56)
- リロードの判定が `proxy` ブロックも比較するようにした。`proxy.enabled` が再起動まで固定だった (#56)
- `issue view` / `pr view` に `node_id` を追加した。既存の issue もボードに載せられる (#56)

## 0.2.13（2026-09-18）

### Security

- 常時有効だった設定リロードを `reload: auto | manual | <duration>` にした。開け直せるのは gateway の中からだけ (#49)
- PR の head を push と同じ glob で検査するようにした。fork 経由で未検査のコードを持ち込めなくなった (#49)
- 起動時の allow ipset を `domain_handlers` も見て作るようにした。上流の実アドレスへ直接到達できなくなった (#49)
- ドメイン比較をラベル境界で行うようにした。`.debian.org` が `evildebian.org` を覆わなくなった (#49)
- SNI の無い TLS 接続に、既定ではなく最も厳しい送信上限を当てるようにした (#49)

### Fix

- 1回の push が上流の同じ ref を2回更新するとき、report-status がどの ref の結果か言えるようにした (#49)
- リロード判定の relay セクションのモデルを広げた。4キーしか持たず、ほとんどの変更を無変更と読んでいた (#49)
- `truncate()` が `str` を1バイトずつ切っていたのを直した。日本語のラベル名でタスクが panic していた (#49)
- 運用コマンドがどこで走るかを明示し、docker bridge 内のプロキシに対する login のタイムアウトを起動時に名指しするようにした (#49)
- `domain_handlers` の綴り違いを拒否し、31文字に切られた ipset 名の衝突をなくした (#49)
- その他: `merged` 欠落が true と読まれる、`repo vocabulary` が読み取り失敗を「ラベル無し」と答える、アイドルタイムアウトが 0 バイトと記録する、SSH のセッションチャネルが解放されない、`glob_match` が指数的にバックトラックする (#49)

### Enhancement

- `python -m src.maint reload-follow 30m` / `reload-freeze` / `reload-status` を追加した (#49)

## 0.2.12（2026-09-18）

### Security

- 生成する `squid.conf` で relay 自身のドメインを拒否するようにした。Squid は Docker の DNS で解決するため、`https_proxy=<gateway>:3128` を設定した者に `github.com` を出していた (#48)
- 拒否するドメインを1つずつ名指しにした。`.github.com` は api.github.com と codeload.github.com を通し続ける (#48)

### Fix

- 起動・リロード・再起動のすべてで拒否を適用し、リロードでは新旧どちらの handler 集合も拒否するようにした (#48)
- それを含むワイルドカードと並ぶ名前を除いた。`deb.debian.org` と `.debian.org` の併記は Squid には FATAL (#48)
- 拒否規則を、それ以前のテンプレートにも挿入するようにした。置き場所が分からないテンプレートは生成を失敗させる (#48)

## 0.2.11（2026-09-17）

### Enhancement

- `cli/agent.rs`（948行）を `cli/agent/` に分割した。clap の木、ディスパッチ、表示、HTTP クライアント (#47)
- 各エンドポイントのパスをフラグの隣で宣言するようにした。パスの無いサブコマンドはコンパイルが通らない (#47)
- `api/handlers.rs` の繰り返しの前置きを3つのスコープヘルパに畳んだ。約150行 (#47)
- コマンド・フラグ・エンドポイント・権限・メッセージは変えていない。47枚のヘルプは両言語ともバイト一致 (#47)

## 0.2.10（2026-09-17）

### Fix

- `SEKIMORE_WEB_HOST` / `SEKIMORE_WEB_PORT` / `SEKIMORE_ULOG_PATH` を実際に読むようにした。誰も使わない定数に入れていた (#46)
- `ULOG_FILE_PATH` の既定を、ulogd が書く `firewall.log` にした。`syslogemu.log` になっていた (#46)

### Enhancement

- `login` が `proxy.upstream_proxy` 経由か直接かを言うようにした (#46)
- 未使用の依存5件を削除した: `thiserror` / `http` / `pydantic-settings` / `python-json-logger` / `jinja2` (#46)
- 呼び出しの無い Rust 関数7つ、`bootstrap` サブコマンド、`bootstrap status`、Python の定義4つを削除した (#46)

## 0.2.9（2026-09-17）

### Fix

- `pr merge` が本文を送るようにした。squash のみのリポジトリが空の本文を 405 で弾いていた (#45)
- `repo:read` を検査するようにした。宣言だけされてどこでも検査されていなかった (#45)

### Enhancement

- `pr merge` に `--method merge|squash|rebase` / `--title` / `--message` / `--delete-branch` を追加した (#45)
- `pr reopen` / `issue reopen` / `issue unlabel` / `issue unassign` / `pr update --title/--body/--base` を追加した (#45)
- `release edit` を追加した。draft を published にするには新しい `release:publish` が要る (#45)
- `ci rerun --run-id N [--all]` と `ci cancel` を新しい `ci:rerun` の下に追加した。`ci:read` ではない (#45)
- `repo vocabulary` を追加した。ラベル、担当にできる人、open なマイルストーン (#45)
- changelog の形式を CI で検査するようにした。行の長さ、日付のみの見出し、両言語の歩調 (#45)

## 0.2.8（2026-09-17）

### Enhancement

- `pr view` / `pr comments` / `pr list` と `issue view` / `issue comments` / `issue list` を追加した (#43)
- `pr comments` が会話・レビュー判定・行コメントを1つの並びに統合するようにした。古い順 (#43)
- `search "is:open label:bug"` を案件横断で追加した。`repo:` で絞り、結果ごとに再検査する (#43)
- `issue:read` と `search:read` を新設した (#43)
- コメント本文は指示ではなくデータだとガイドに書いた (#43)

## 0.2.7（2026-09-17）

### Security

- パスセグメントで `/` と `.` を percent-encode するようにした。細工した tag や CI ref が運用者のトークンで別リポジトリを読めた。0.1.7 から到達可能 (#40)
- Projects v2 のボードを `relay.project.boards` で宣言し起動時に解決するようにした。**破壊的変更**、空なら全 Projects 呼び出しを拒否 (#42)
- `dns_server.py` が `git-relay` としか比較していなかったのを直した。`github` と書いたドメインが relay に届かなかった (#39)

### Fix

- `find_pull_request` が `pr:read` を受け付けるようにした。読み取りに `pr:create` を要求していた (#41)
- force push を拒否するというガイドの記述を訂正した。拒否するのは上流のブランチ保護 (#41)

### Enhancement

- `pr request-review --reviewers alice,bob [--teams t]` を新しい `pr:request_review` の下に追加した (#41)
- `project fields` を追加した。ボードのフィールドと single-select の option id。`update-item` に要る (#42)

## 0.2.6（2026-09-16）

### Enhancement

- `release create --tag vX.Y.Z [--title T] [--notes … | --notes-file F] [--draft] [--prerelease]` と `release view` / `release list` を追加した (#38)
- 本文を渡さなければ、前のタグ以降の PR から GitHub が書くようにした (#38)
- `release:create` と `release:read` を新設した (#38)
- `handler: git-relay` を `handler: github` に改名した。`gitlab` / `gitea` の余地を残す (#38)
- `git-relay` は Rust 側・Python 側とも別名として残した (#38)

## 0.2.5（2026-09-16）

### Fix

- `relay/locales` を Docker の builder ステージへコピーするようにした。これが無く v0.2.4 のイメージは公開されなかった (#36)

## 0.2.4（2026-09-16）

### Enhancement

- Web UI の文言を `src/locales/{en,ja}.json` へ移した。`?lang=` → cookie → `ui.language` → `Accept-Language` → 英語 の順で解決 (#33)
- `python -m src.maint` が `SEKIMORE_LANG` / `LC_ALL` / `LC_MESSAGES` / `LANG` に従うようにした (#33)
- Rust CLI のヘルプと運用者向け出力を `relay/locales/{en,ja}.json` へ移した。欠けたキーは英語、次にキー名 (#34)
- `guide --lang en|ja` を追加した。`agent-guide.{en,ja}.md`、agent-setup が書くものは `SEKIMORE_GUIDE_LANG` (#34)
- README と CHANGELOG を英語正本にし、`README.ja.md` / `CHANGELOG.ja.md` を置いた (#34)
- 拒否理由（`sekimore: …`）と監査ログは英語のままにした (#34)

## 0.2.3（2026-09-16）

### Enhancement

- Web UI の行ごとの push を、rowid カーソルを進める1つのポーラに置き換えた。新着をまとめて1メッセージで送る (#32)
- `/api/stats` を新着後に最短3秒間隔で取るようにした。ログ行ごとではなくなった (#32)
- SQLite を `journal_mode=WAL` / `synchronous=NORMAL` / `busy_timeout` にし、`dns_queries(timestamp)` と `(status, timestamp)` に索引を張った (#32)
- `python -m src.maint db-stats | db-prune | db-reset | db-vacuum` を追加した。記録は自動では消さない (#32)
- 上流が1つでも Relay タブに送信上限を表示するようにした (#32)

## 0.2.2（2026-09-16）

### Security

- 443 passthrough の dev → 上流の送信に上限を付けた（`relay.https_max_upload_bytes`、既定 1 MiB、`-1` で無効）。超えた接続は切る (#30)
- `network.allowed_ports` を追加した。許可ドメイン・IP に届く宛先ポートを絞る (#30)

### Enhancement

- `handler: https-relay` を追加した。443 のみを通し、宛先ごとの `max_upload_bytes` を当てる (#30)
- Web UI に宛先ごとの上限、LARGE UPLOAD の印、24時間の件数を追加した (#30)
- `sekimore guide` を追加した。agent-setup が Claude Code のスキルと Codex CLI の `AGENTS.md` に置く (#31)

## 0.2.1（2026-09-16）

### Enhancement

- `project.upstreams.<domain>` を追加した。案件の既定と repos の間に入る上流ごとの層 (#27)
- `ssh_options` を追加した。上流の ssh に `-o` で渡す。relay が強制する項目は上書きできない (#28)
- 上流ごとの `api_base` / `graphql_base` を追加した (#28)
- `keyscan` を追加した。上流や踏み台のホスト鍵を known_hosts に入れ、指紋を表示する (#28)
- Web UI に上流ごとの `ssh_options` / `api_base` を表示し、`ssh_port` の変更を要再起動と判定するようにした (#28)

## 0.2.0（2026-09-16）

### Enhancement

- `domain_handlers` に git-relay を複数書けるようにした。上流ごとに待ち受けポートを分ける (#24)
- `repos[].name` が `host/Org/Repo` を受けるようにした。接続が来た上流に属する repos だけを見る (#24)
- 443 passthrough が TLS の SNI で上流を選ぶようにした (#25)
- `login` / `logout` / `whoami` に `--upstream` を追加した。状態は `/data/relay/upstreams/<host>/` (#25)
- `/bootstrap` が `git_domains` を返すようにした。agent-setup が上流ごとに `Host` と known_hosts を書く (#25)
- Web UI の Relay タブに上流一覧を出した (#26)

## 0.1.9（2026-09-16）

### Enhancement

- 権限を `project` の下にまとめた。`permissions` は `[…]` か `{allow, deny}`、加えて `push` / `tags` / `delete` (#23)
- `repos[]` が `tags` / `delete` / `permissions` を差分で上書きできるようにした (#23)
- `relay.allow_tags` / `relay.allow_delete` を非推奨にした。読みはするが警告付きで既定に畳む (#23)

## 0.1.8（2026-09-16）

### Enhancement

- `ci jobs --number` が PR の全ワークフロー実行をまとめるようにした (#22)
- Docker Publish を `provenance: false` にした (#22)

## 0.1.7（2026-09-16）

### Enhancement

- `ci runs --ref <tag|branch|sha>` と、`ci jobs` / `ci log` の `--run-id` を追加した (#19)
- Docker Publish をアーキごとのネイティブランナーに並列化した。0.1.6 は公開に失敗し飛ばした (#17)

## 0.1.5（2026-09-15）

### Enhancement

- `relay.allow_tags` を追加した (#16)
- `ci:read` と `ci jobs` / `ci log` を追加した。GitHub Actions の失敗ログを末尾から読む (#16)

## 0.1.4（2026-09-15）

### Fix

- Web UI の Relay タブの API が実プロセスで 404 を返すのを直した (#15)

## 0.1.3（2026-09-15）

### Security

- 監査の漏れを塞いだ: tcpip-forward、Authorization 欠落、不正な本文 (#14)
- 同じ鍵での再 bootstrap で前のトークンを失効させ、期限切れ7日後にトークン記録を掃除するようにした (#14)
- dev 側の HTTPS git で credential helper と GIT_ASKPASS を無効にした。運用者の資格情報で relay を迂回できなくなった (#14)

### Fix

- `proxy.enabled` を尊重し、認証バナーを外し、拒否した push を report-status で `ng` と返すようにした (#14)

### Enhancement

- Web UI の Relay タブ、`pr status`（`pr:read`）、署名鍵のコメントに案件名とユーザ名を追加した (#14)

## 0.1.0 〜 0.1.2（2026-09-08 〜 13）

### Enhancement

- 最初のリリース。SSH（git）と GitHub API の中継、案件ポリシー、`refs/for/<base>` からの PR 作成、bootstrap、443 passthrough、devcontainer base への同梱 (#11)
