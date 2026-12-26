<div align="center">
  <img src="../assets/brand/logo.png" alt="Custodexa — Guard Access. Preserve Evidence." width="440">
</div>

<p align="center"><a href="../../README.md">English</a> | <a href="../zh-TW/README.md">繁體中文</a> | <b>日本語</b> | <a href="../README.md">他の言語 →</a></p>
<p align="center"><a href="#クイックスタート">クイックスタート</a> · <a href="https://custodexa.org/ja/">公式サイト</a> · <a href="https://custodexa.org/ja/docs/quickstart/">オンラインドキュメント</a></p>
<p align="center">
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=alert_status" alt="Quality Gate"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=security_rating" alt="Security Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=sqale_rating" alt="Maintainability Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=reliability_rating" alt="Reliability Rating"></a>
  <a href="https://github.com/custodexa/custodexa/releases"><img src="https://img.shields.io/github/v/release/custodexa/custodexa" alt="Latest release"></a>
  <a href="https://github.com/custodexa/custodexa/commits"><img src="https://img.shields.io/github/last-commit/custodexa/custodexa" alt="Last commit"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="License: AGPL-3.0-only"></a>
</p>

**誰が何に接続し、何をしたのか。録画が答えます。**

オープンソースの特権アクセスゲートウェイです。入口はブラウザ、ターゲット側の導入は不要で、
すべての接続はポリシーを通ってから開きます。セッションは録画され、テキスト端末にはコマンドや文の記録も残ります。
証拠パッケージには、監査人がオフラインで検証できる署名が付きます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/architecture-dark.svg">
    <img alt="アーキテクチャ図。運用担当者はブラウザから Custodexa ゲートウェイ（認証ゲート、ポリシーエンジン、プロトコルプロキシ、監査、証拠エクスポート）を経由して、SSH、RDP/VNC、データベース、Kubernetes の各ターゲットへ接続します。ターゲット側へのエージェント導入は不要です。セッション録画は全プロトコルに対応し、コマンドと文の記録はテキスト端末を対象とします。監査区間は Ed25519 のチェックポイントチェーンで保全されます。" src="../assets/architecture-light.svg" width="920">
  </picture>
</p>

## クイックスタート

対応する Linux サーバーではインストールパッケージと `custodexa.sh` でインストール、バックアップ、アップグレードを行います。`scripts/quickstart.sh` は開発と macOS／Windows での評価用です。

CentOS 7 へのプラットフォームのインストールはサポートしていません。管理スクリプトには Bash 4.4 以上が必要です。バージョンは `bash --version` で確認できます。CentOS 7 のホストは引き続きプラットフォームの管理対象にできます。

ディスク：空き容量 40 GB 以上。そのうち Docker データフォルダーに約 10 GB が必要です。録画とバックアップは別に見込みます。増加の見積もりは[キャパシティとストレージの計画](./QUICKSTART.md#6-キャパシティとストレージの計画)を参照してください。1.23.0 へのアップグレードでは、データベースの変換のために追加の空き容量が必要です。データベースのサイズの約 2 倍に 2 GiB を足した容量です（[詳細](./ops/upgrade-sop.md#同梱データベースを-postgresql-18-に変換する)）。

1.14.0 以降のリリースに含まれるダウンロード案内スクリプトは、最新版のパッケージと `SHA256SUMS` を取得し、パッケージの SHA-256 を照合して `/opt/custodexa` に展開した後、管理メニューを開きます。

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash
```

別の導入先を使う場合は `--dir` を付けます：

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash -s -- --dir /srv/custodexa
```

`--version` を付けなければ最新版を導入します。特定のバージョンを導入する場合は `--` の後に `--version <バージョン>` を加えます。

先にスクリプトを確認する場合は `curl -fsSLO https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh` の後に `sudo bash get-custodexa.sh` を実行します。既存のデプロイは上書きせず、その `custodexa.sh` に引き継ぎます。案内スクリプトは SHA-256 のみ確認します。パッケージ署名は以下の手順で手動確認し、イメージ署名は `custodexa.sh` が扱います。

Bash または Zsh で先に `set -o pipefail` を実行すると、案内スクリプトのダウンロードに失敗した場合にパイプライン全体がゼロ以外の終了コードを返します。ダウンロード後に実行する場合は、最初のコマンドが成功してから次を実行してください。`CX_GET_RELEASE_BASE` を別のリリース端点に設定すると、その端点のパッケージと `SHA256SUMS` の両方を信頼することになります。ハッシュの一致だけでは発行元の身元は確認できません。

パッケージ署名を手動確認するには、`custodexa-<バージョン>.tar.gz`、
`SHA256SUMS`、`SHA256SUMS.sigstore.json` を同じフォルダーにダウンロードし、検証してから展開してインストールします。
1 行目はリリースの `MANIFEST.json` から最新バージョンを読み取ります。別のバージョンを使う場合は
`VERSION=X.Y.Z` のように自分で設定してください。

```bash
VERSION=$(curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/MANIFEST.json | sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p')
base=https://github.com/custodexa/custodexa/releases/download/v${VERSION}
curl -fsSL -O "$base/custodexa-${VERSION}.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sudo tar -xzf "custodexa-${VERSION}.tar.gz" -C /opt
sudo /opt/custodexa/custodexa.sh install
```

`install` は何かを書き込む前にホストを確認し、シークレットを生成して `.env` を作成し、イメージを取得して
リリースイメージのマニフェストダイジェストを確認し（ローカルビルド時はパッケージソースを先に確認）、スタックを起動してバックエンドが準備完了を報告するまで待ち、
最後に URL と管理者のログイン情報を表示します。すでに記入済みの値には手を触れません。
`custodexa.sh status` は何も変更せずにデプロイの状態を表示します。オフラインのホスト、各ステップの確認内容、
フォルダー構成は[インストールパッケージからのインストール](QUICKSTART.md#インストールパッケージからのインストール)を参照してください。

そのほかのコマンド：`backup` は 1 つのバックアップファイルを書き出します（暗号化と録画の同梱を選べます）。`restore <バックアップファイル>` はそれをリストアします。`rollback` は直前のアップグレードの前のバージョンに戻します。`start` と `stop` はデプロイ全体を起動または停止します。[管理スクリプトによるバックアップ](ops/backup-and-restore.md#38-管理スクリプトによるバックアップパッケージのデプロイ)を参照してください。

スクリプトの画面はシステムの言語で表示されますが、`sudo` ではその設定がリセットされることが多く、その場合は
英語になります。日本語または繁体字中国語で表示するには、`custodexa.sh` の各コマンドに `--lang ja` または
`--lang zh-TW` を付けます。メニューを使う場合は `sudo /opt/custodexa/custodexa.sh --lang ja` を実行します。

`install --images-from source` はパッケージ内のソースのチェックサムを確認してから backend と frontend をローカルでビルドします。時間がかかり、上流イメージ、ベースイメージ、ビルド依存関係は別途取得するため、完全なオフライン手段ではありません。既定の `auto` はホスト、オフラインバンドル、GHCR、Docker Hub、ローカルビルドの順に試します。レジストリーに接続できないホストでは、対応するアーキテクチャのバンドルと `custodexa.sh load` を使います。

パッケージのデプロイでは `sudo /opt/custodexa/custodexa.sh upgrade` は新しいバージョンを照会するだけで、デプロイを変更しません。`sudo /opt/custodexa/custodexa.sh upgrade <バージョン>` またはメニューのアップグレードから開始します。スクリプトは停止時間をプレビューし、サービスを停止してバックアップを取ります。外部データベースもバックアップに含まれます。アップグレードが成功すると、古いバージョンの backend と frontend のイメージを削除し、新しいバージョンと 1 つ前のバージョンのものだけを残します。このクリーンアップを省略するには `--keep-images` を付けます（1.17.6 以降）。イメージが削除されたバージョンのバックアップをリストアするには、そのイメージをレジストリまたはそのバージョンのオフラインイメージバンドルから再取得する必要があります。自動ロールバックはありません。元に戻すには `sudo /opt/custodexa/custodexa.sh rollback` を実行します。新しいバージョンがデータベースを変更していなければ、前のバージョンに戻り、データは保持されます。変更していた場合は何も変更せず、そのアップグレードが取ったバックアップをリストアする `restore` コマンドまたは手動の手順を表示します。[アップグレード SOP](ops/upgrade-sop.md#管理スクリプトによるアップグレード)と[バックアップとリストア §5.1](ops/backup-and-restore.md#51-管理スクリプトでアップグレードした後アップグレード前のバージョンに戻す)を参照してください。古い git clone デプロイは `custodexa.sh` に拒否されるため、[手動移行の節](ops/upgrade-sop.md#古いソースデプロイの手動移行)に従って計画してください。

1.13.x のパッケージデプロイから初めて 1.14.0 にアップグレードする場合、インストール済みの 1.13.x スクリプトは `--images-from` を受け付けません。フラグを付けずに実行すると、1.14.0 側は `auto` を使います。1.14.0 のインストール後、以降のアップグレードではソースからのビルドを選べます。

macOS や Windows で評価する場合、または開発に参加する場合は、ソースから実行します。

```bash
git clone https://github.com/custodexa/custodexa.git
cd custodexa
bash scripts/quickstart.sh --up
```

このスクリプトは `.env` を確認し（初回はテンプレートから作成します）、未設定のシークレットを
CSPRNG で生成し、スタックを起動し、バックエンドが healthy になるまで待ってから、URL と管理者の
ログイン情報を表示します。すでに記入済みの値には手を触れません。

既定では、プラットフォーム自身のマスターキーがディスクへ書き出されることはありません。最初に
アクセスすると**マスターキー初期化ページ**が開き、キーはお使いのブラウザ内で生成されます。
必ず保管してください。再起動のたびに、再入力するまでシールされた状態が続きます。無人での運用が
必要な場合は、`.env` で `env` モードまたは KMS モードへ切り替えられます。手作業で進めたい場合は、
`.env.example` を `.env` へコピーし、ファイル内の注記に従ってから `bash scripts/quickstart.sh --up` で
起動してください。Linux ホストでは、最初の起動の前に録画ディレクトリを準備します（[サービスの起動](QUICKSTART.md#3-サービスの起動)を参照）。
Windows では WSL の中でスクリプトを実行してください。

スタックはポート 443 で https を提供し、80 はそこへリダイレクトするため、アドレスにポート番号は
付きません。そのポートを別のサービスがすでに使っているホストでは、`.env` の `TLS_HTTPS_PORT` と
`TLS_HTTP_PORT` で別の組を指定します。初期状態では自身で生成した証明書を使うため、スクリプトが表示するアドレスは、付属の認証局をインストールするまで
ブラウザの警告を伴って開きます。認証局は `/custodexa-ca.crt` からダウンロードし、接続元の
マシンへ配布してください。すでに運用しているロードバランサーへ TLS を任せる方法は
[QUICKSTART.md](QUICKSTART.md) を参照してください（`.env` に `TLS_MODE=external` を設定します）。
同様に、PostgreSQL を自前のサーバーに置くには `EXTERNAL_DB_HOST` の 1 行だけで済み、残りはスクリプトが導き出します。
詳細は同じガイドにあります。

自分のホスト名で提供するには、その名前を `.env` に書きます。プロキシの設定には起動時に反映されます。
初回起動で生成された証明書は、削除するか差し替えるまで `tls/` に残ります。その手順と反映方法は
[自分のドメインと証明書へ切り替える](QUICKSTART.md#自分のドメインと証明書へ切り替える)を参照してください。

```bash
TLS_DOMAIN=bastion.example.com
PUBLIC_BASE_URL=https://bastion.example.com
# 自分の tls/fullchain.pem と tls/privkey.pem を使う場合のみ：
TLS_MODE=provided
```

`admin` と初期パスワード（インストール時に表示されたもの、または `.env` で設定したもの）でログインします。初回ログインでは必須のパスワード
変更を求められ、その後に資産の登録と接続の開始へ進めます。

工場出荷時のパスワードや鍵は存在しません。`.env` の `JWT_SECRET`、`DB_PASSWORD`、
`ADMIN_INITIAL_PASSWORD` にはご自身の値が必要です（未設定のものはどちらのスクリプトも生成します）。
マスターキーは、既定では初期化ページから、その他の鍵モードでは `ENCRYPTION_KEY` または KMS から
供給されます。これは意図的な設計です。踏み台ホストが初期認証情報のまま稼働してよいことはありません。
設定項目の全体、開発モード、トラブルシューティングは [QUICKSTART.md](QUICKSTART.md) が扱います。

**開発に参加したい場合。** `.env` の `COMPOSE_FILE=docker-compose.dev.yml` のコメントを外すと
開発スタックへ切り替わります（フロントエンドとバックエンドのホットリロードに加え、接続を
試せるテスト用ターゲットが含まれます）。開発スタックは独自のデータベースと入口を持つため、スクリプトは
`EXTERNAL_DB_HOST` や `TLS_MODE=external` との併用を拒否します。まずは [CONTRIBUTING.md](CONTRIBUTING.md) からお読みください。

## Custodexa を使う理由

多数のサーバーとデータベースを管理しているチームは、いずれ同じ問題に突き当たります。

- **インシデントの後に答えが出せない。** 誰が、いつ、どのマシンへ接続し、何をしたのか。
  手元にあるのはシェル履歴と推測だけです。
- **認証情報があちこちにある。** root パスワードやデータベースの認証情報がメモアプリや
  チャットで受け渡され、一人の退職が全社的な入れ替えを強います。
- **監査人は証拠を求める。** 「統制はあります」では監査は通りません。実際に提出できる
  完全な操作ログとセッション録画が必要です。

## ひとつの接続、五つのゲート

すべてのセッションが同じ道を通り、証拠はその途中で出来上がります。

| | 何をするか |
|---|---|
| **01 認証ゲート** | ローカルアカウント、LDAP と Active Directory、OIDC シングルサインオン、TOTP による多要素認証、そしてディレクトリサービスが止まった日のためのブレークグラス経路。 |
| **02 ポリシーエンジン** | 資産ごとに開放、理由必須、承認必須の三段階を設定します。承認された時点で期限つきの権限がそろい、あいだに空きはありません。「なぜこの人が接続できるのか」に答えが出せます。ロールベースの権限は、誰がどのマシンのどのアカウントを使えるかまで届きます。 |
| **03 プロトコルプロキシ** | SSH、RDP、VNC、MySQL、PostgreSQL、SQL Server、Redis、Kubernetes exec が、いずれもブラウザのタブひとつで開きます。認証情報はこの層で終端し、ブラウザには届きません。ワンタイムの接続トークンとホストキー検証を備えます。危険なコマンドとデータベースの文はその場で警告または遮断でき、クリップボードとファイル転送の内容も記録されます。 |
| **04 認証情報のローテーション** | Linux と Windows のローカルアカウントをスケジュールで変更し、新しいパスワードはターゲット上で自己検証、失敗はターゲット上でロールバックします。ローテーション証跡レポートが、アカウントごとに何日変更されていないかを示します。 |
| **05 録画と監査** | すべてのプロトコルで全セッションを録画し、再生（シーク、速度調整）できます。コマンドと文の記録は vim のような全画面プログラムも正しく扱います。Webhook 通知、区間を保全するチェックポイントチェーン、マニフェストと署名を収めた証拠パッケージ、オブジェクトストレージへの遠隔地コピーを備えます。 |

アラート、承認待ちの申請、緊急接続の事後レビューをまとめて処理し、項目ごとの結果を確認できます。
ダッシュボードから操作ログへ移動して、過去の毎日のセキュリティ確認記録を閲覧できます。
通知チャネルごとに、すべてのアラート、中と高のアラート、高のみを選んで通知でき、既定ではすべて通知します。
コンプライアンスマップで署名付きレポートを作成し、指定した保存期間中はダウンロードセンターから取得できます。

**完全なオープンソース、単一エディション。** エンタープライズ版も、有料で解放される機能もありません。
見えているものがすべてで、ライセンスは AGPL-3.0-only です。

**導入は簡単。** docker compose のコマンドひとつで起動し、出荷時から https を提供します。
バックエンドには、ターゲットホストと、設定した外部の ID プロバイダー、鍵管理サービス、
通知チャネル、オフサイト保管先へのネットワーク接続が必要です。

## 既存のやり方との比較

比べているのは方式であって、製品名ではありません。各列は一般的な形を述べたもので、
お使いの環境とは異なる場合があります。各セルの読み取り基準と確認日は
[比較ページ](https://custodexa.org/ja/docs/compare/)にあります。

| | SSH 踏み台 | VPN | オープンソース踏み台 | 商用 PAM | Custodexa |
|---|---|---|---|---|---|
| **アクセスの境界** | ホスト一台へのログインをそのまま許す | ネットワークの一区画をまとめて通す | ターゲット一台を権限の単位とする | ターゲット一台またはアカウントを権限の単位とする | 資産ごとに開放、理由必須、承認必須を設定できます |
| **接続前の承認** | 承認は置かれていない | トンネルを張るときに一度だけ権限を出す | 実装により、接続ごとの承認は置かれていない | 申請と承認の流れを備える | 承認された時点で期限つきの権限がそろい、あいだに空きはありません |
| **データベースの文の監査** | 管轄の外にある | ネットワーク層までが範囲で、文は解析しない | 実装により、一部のプロトコルを扱う | バージョンにより、備えるものもある | 実行の前に記録し、危険な文はその場でブロックできます |
| **証拠のパッケージ化** | ログから自分でまとめる | 接続ログを自分でまとめる | 記録と録画の書き出しを備える | レポートと書き出しを備える | 一つの ZIP にマニフェストと署名が入り、ファイルごとのハッシュをオフラインで検証できます |
| **認証情報のローテーション** | 人手で管理する | ディレクトリサービスに任せる | 実装により、人手で管理する | スケジュールでのローテーションを備える | Linux と Windows をスケジュールで変更し、ローテーション証跡レポートが付きます |
| **ライセンス** | OS に含まれるコンポーネントのライセンスをそのまま使う | 実装により、オープンソースと商用が並ぶ | オープンソースのライセンスが中心 | 商用の購読または買い切りライセンス | オープンソース、AGPL-3.0-only、コードを自分で確認できます |

## スクリーンショット

| | |
|---|---|
| ![ダッシュボード](../../screenshots/dashboard-overview.png) | ![ワークスペースの Web ターミナル](../../screenshots/workspace-terminal.png) |
| ![コマンドログ付きのセッション再生](../../screenshots/session-playback.png) | ![コマンド監査](../../screenshots/command-audit.png) |

左上から右下の順に、ダッシュボード、ワークスペースの Web ターミナル（利用者の
ウォーターマーク付き）、セッション単位のコマンドログを伴う再生画面、セッションを横断した
コマンド監査です。

## アーキテクチャ

**バックエンド** Go · Gin · GORM · PostgreSQL 18　**フロントエンド** Vue 3 · Element Plus · Vite
**テキストターミナル** xterm.js とバックエンドの独自プロキシ　**グラフィカルプロトコル**
Apache Guacamole（guacd。RDP/VNC のみ）

システム全体を形づくっている決定が 2 つあります。

- **プロトコルのハンドシェイクはすべてバックエンドで行われます。** ブラウザはディスプレイと
  キーボードにすぎません。「フロントエンドは平文の認証情報に触れない」が成り立つのはこのためです。
  `backend/internal/proxy/` を参照してください。
- **SSH、データベース CLI、Kubernetes exec は単一のテキストターミナル基盤を共有します。**
  録画、コマンド監査、遮断、リアルタイム監視は一度だけ実装され、6 種類のテキストプロトコル
  （SSH、MySQL、PostgreSQL、SQL Server、Redis、Kubernetes exec）に同じかたちで適用されます。
  RDP と VNC のセッションは guacd を経由し、録画されます。

## AI agent からの接続

MCP サーバーは Custodexa のバックエンド自身が `POST /api/v1/mcp` で streamable HTTP として
提供するため、別途デプロイするものはありません。

streamable HTTP に対応したホストは `https://<お使いの Custodexa>/api/v1/mcp` へ直接接続し、
agent token を `Authorization: Bearer` で送ります。stdio でローカルのサーバーを起動することしか
できないホストは、代わりに [`custodexa-mcp`](https://github.com/custodexa/custodexa-mcp) アダプターを
使います。このアダプターは、すべての呼び出しを同じエンドポイントへ転送するだけで、自身では何も判定しません。
インストールは `go install github.com/custodexa/custodexa-mcp@latest` で行うか、
[Releases](https://github.com/custodexa/custodexa-mcp/releases) からバイナリを入手してください。

agent チャネルで許される範囲は次のとおりです。

- **agent のセルフサービス作成は出荷時に無効です。** agent は管理者が作成し、それぞれに人間の
  責任者を指定します。セキュリティポリシーでセルフサービス作成を許可すると、有効な人間のユーザーは
  だれでも自分が責任者となる agent を作成できます。
- **agent token には必ず有効期限があります。** 平文が表示されるのは発行時の一度だけです。
- **agent が接続できるのは、`request_access` で申請して承認された資産だけです。** 「承認者の承認が必要」の資産では、
  申請は人間の承認者の判断を待ちます。「申請不要」と「理由の入力で接続可」の資産は申請の時点で承認され、
  出荷時の既定は「申請不要」です。
- **ツール呼び出しはすべて記録されます。** ツール呼び出し台帳は引数と判定を保存し、拒否された呼び出しも
  含みます。agent 自身のタスクやセッションに結びつけられない呼び出しは拒否され、HTTP リクエストの監査に
  記録されます。
- **agent へ返す内容はマスクされ、録画には元の画面が残ります。** マスクされるのは有効な出力ルールに
  一致した部分だけで、出荷時のルールはカード番号と秘密鍵のヘッダーを対象とします。

10 種類のツールとその挙動は [docs/API_SPEC.md](../API_SPEC.md) の MCP の章にあります。
token のローテーション、インシデント対応、agent の承認設定は
[ops/deployment-topology-limits.md](ops/deployment-topology-limits.md) を参照してください。

## ビルド済みイメージ

1.13.0 から、リリースタグごとに CI が backend と frontend のイメージをビルドし、
`linux/amd64` と `linux/arm64` 向けに公開しています。

| レジストリ | イメージ |
|---|---|
| GitHub Container Registry（主） | `ghcr.io/custodexa/backend`、`ghcr.io/custodexa/frontend` |
| Docker Hub（ミラー、digest は同一） | `docker.io/custodexa/backend`、`docker.io/custodexa/frontend` |

タグはリリースのバージョンに従います。

- 正式リリース `vX.Y.Z` のタグは `X.Y.Z` です。その minor 系列で最も高いリリースであれば `X.Y` も付き、
  GitHub Container Registry では、すべての正式リリースの中で最も高いときに `latest` も付きます。
- Docker Hub には `X.Y.Z` と `X.Y` だけがあり、`latest` タグが付くことはありません。
- プレリリースは完全なバージョン番号だけで GitHub Container Registry に公開され、Docker Hub へはミラーされません。
- 公開済みの `X.Y.Z` が上書きされることはありません。修正は新しいパッチリリースとして出します。

各イメージには本リポジトリのリリース workflow による署名があり、ビルドの来歴証明（provenance）と
SPDX 形式の SBOM attestation が付いています。確認するときは、先に `VERSION` を取得したバージョンに
設定してください（例：`VERSION=X.Y.Z`）。

```bash
cosign verify ghcr.io/custodexa/backend:${VERSION} \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa \
  --predicate-type https://spdx.dev/Document/v2.3
```

1 つ目は署名を、2 つ目はビルドの来歴証明を、3 つ目は SBOM を検証します。SBOM にはイメージ内の
パッケージとそのバージョンが載っています。同じコマンドは `frontend` にも、`docker.io/custodexa/` の
Docker Hub ミラーにも使えます。

各イメージは `/usr/share/doc/custodexa/` に本プロジェクトの `LICENSE`、`NOTICE`、
`THIRD-PARTY-LICENSES.md`、`licenses/` を含み、`org.opencontainers.image.licenses=AGPL-3.0-only`
のラベルが付いています。guacd のイメージは公開していません。compose ファイルは公式の
`guacamole/guacd:1.6.0` を digest で固定してそのまま使います。

既定の `auto` では、リリースイメージをマニフェストのダイジェストで確認し、ほかの取得元が失敗した場合だけ
確認済みのパッケージソースから自身のイメージをビルドします。`--images-from source` では自身のイメージを
直接ビルドし、上流イメージは別に取得します。起動後は各コンテナーのイメージ ID を記録と照合します。
ソースからの実行はこれまでどおり使えます。リポジトリの compose ファイルは公開イメージを参照しません。
`scripts/quickstart.sh` は引き続きソースツリーから `custodexa/backend:latest` と `custodexa/frontend:latest` を
ビルドし、これらを pull することはありません（`pull_policy: never`）。

## ドキュメント

> クイックスタート、運用ガイド、セキュリティと貢献に関する文書は、英語・繁体字中国語・日本語で提供しています。
> API とデータベースのリファレンスは単一の言語で維持しています。

三言語のドキュメント一覧は [ドキュメント索引](../README.md) にあります。

| やりたいこと | 読むもの |
|------|------|
| 導入して運用する | [QUICKSTART.md](QUICKSTART.md)（セットアップ、設定、トラブルシューティング）、[ops/](ops/)（バックアップと復旧、アップグレード、デプロイ構成、プラットフォーム認証情報のローテーション、スタンバイ切り替え） |
| 開発に参加する | [CONTRIBUTING.md](CONTRIBUTING.md)（DCO、作業の流れ）、[docs/dev/](../dev/)（アーキテクチャとテストの規律）、[openspec/specs/](../../openspec/specs/)（振る舞いの仕様。細部はこれが正となります） |
| API やスキーマを調べる | [docs/API_SPEC.md](../API_SPEC.md)、[docs/DB_SCHEMA.md](../DB_SCHEMA.md) |
| セキュリティ問題を報告する | [SECURITY.md](SECURITY.md)（非公開の報告窓口と対応方針） |

## 設計上の境界

導入前に知っておく価値のある点です。

- **Custodexa が統制できるのは、そこを通る接続だけです。** ターゲットホストへ直接つながる通信は
  視界の外にあります。ネットワーク層（ファイアウォールやセキュリティグループ）で直接アクセスを
  塞ぎ、踏み台を唯一の入口にしてください。
- **テキストに基づくコマンド監査には原理的な限界があります**（一部の全画面プログラムの端の
  挙動、エコーのない入力）。判断に迷う場合は、**セッション録画の再生**が真実の拠りどころです。
  実際の画面を記録したものであり、再構成も推測も含みません。
- **監査の書き込みに失敗しても接続が切られることはありません。** ただし UI は、何事もないかの
  ように振る舞うのではなく、機能が低下した状態であることを明確に示します。

## 関連プロジェクト

- [Apache Guacamole](https://guacamole.apache.org/) - クライアントレスのリモートデスクトップゲートウェイ

## ライセンス

本プロジェクトは **GNU Affero General Public License バージョン 3 のみ（AGPL-3.0-only）** のもとで公開されています。
全文は [LICENSE](../../LICENSE) を参照してください。

AGPL のネットワーク条項（第 13 条）は、本ソフトウェアを改変してネットワークサービスとして
提供する場合、その改変版に対応する完全なソースコードを、当該サービスの利用者へも提供することを
求めています。

**単一エディション、階層なし。** エンタープライズ版も、有料での機能解放も、別ライセンスの
モジュールもありません。コントリビューションは CLA ではなく DCO のもとで受け入れます
（[CONTRIBUTING.md](CONTRIBUTING.md) を参照）。本プロジェクトは、外部からのコントリビューションを
クローズドソースのライセンスへ再ライセンスする権利を求めませんし、保有もしません。

### サードパーティコンポーネント

配布物には 297 件のサードパーティコンポーネントが含まれ、それぞれが元のライセンスを保持して
います。一覧は [THIRD-PARTY-LICENSES.md](../../THIRD-PARTY-LICENSES.md)、Apache License 2.0 の
帰属表示は [NOTICE](../../NOTICE)、ライセンス本文の写しは [`licenses/`](../../licenses/) にあります。

コンテナイメージは Alpine Linux をベースとし、別プロセスとして動作する GPL/LGPL コンポーネントを
含みます。バージョン表と、対応するソースコードの入手方法は
[THIRD-PARTY-LICENSES.md](../../THIRD-PARTY-LICENSES.md) の第 3 節にあります。ソースコードへ
到達できない場合は、リポジトリの issue でお知らせください。
