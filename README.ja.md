# Watchtower Maintenance Platform

GitHub リポジトリ、ローカルフォルダー、隔離されたソース対象を一元管理するメンテナンスプラットフォームです。リポジトリ台帳、アプリケーション、ジョブ、スキャン、SBOM メタデータ、コンポーネント、脆弱性、finding、VEX statement、通知、修復アクションを追跡します。

Watchtower は、多数のリポジトリを保守するチームが次のような問いに答えるための単一の場所を提供することを意図しています。

- 現在スコープ内にあるリポジトリとアプリケーションはどれか。
- 古い、または失敗したスキャンを持つアプリケーションはどれか。
- 各アプリケーションに影響するコンポーネント、脆弱性、finding は何か。
- 通知、GitHub issue 作成、検証、クローズが必要な脆弱性はどれか。
- VEX 例外として受け入れられた finding はどれで、いつ再レビューすべきか。

## 機能

- **リポジトリとアプリケーション台帳**: GitHub リポジトリ、ローカルフォルダー、隔離ソース対象を登録し、ソースツリーからアプリケーションと技術メタデータを検出します。
- **定期/手動スキャン**: stale なリポジトリに対して直接、または scheduler 経由でスキャンを enqueue します。
- **SBOM と artifact 保存**: Syft で CycloneDX source SBOM を生成し、SBOM、scanner JSON、ログを MinIO 互換 object storage に保存します。
- **脆弱性/セキュリティスキャン**: OSV-Scanner, Trivy, Grype, Gitleaks, Semgrep の結果を中央 finding に正規化します。
- **Finding ライフサイクル管理**: open, resolved, stale, duplicated, false-positive, evidence-gap をアプリケーション横断で追跡します。
- **VEX と例外処理**: non-affected, accepted-risk, review-needed の判断を期限と invalidation check 付きで記録します。
- **修復ワークフロー**: GitHub issue 作成、issue close、修復検証、依存更新キュー、AI fix 候補、auto-merge eligibility check を準備します。
- **通知**: 設定済みの Slack, Discord, SMTP チャンネルへ finding 通知を enqueue して配信します。
- **ガバナンス/運用ダッシュボード**: KPI、SLA 状態、スキャン健全性、scanner coverage、storage pressure、RBAC review、rollout readiness、日次/週次/月次運用チェックを公開します。
- **隔離レーン対応**: GitHub 管理リポジトリと機密性の高いローカル/隔離コードパスを、同じ台帳とスキャンモデルで可視化します。
- **監査ログと token role**: bearer token で API 操作を保護し、監査可能なアクションを記録します。

## アーキテクチャ

ローカルスタックは次で構成されます。

- **API**: `/v1` 配下の FastAPI サービス。
- **Worker**: リポジトリの clone/copy、アプリケーション検出、scanner 実行、artifact 保存、finding 更新を行うジョブランナー。
- **Scheduler**: stale scan を定期的に enqueue します。
- **PostgreSQL**: リポジトリ、アプリケーション、ジョブ、スキャン、SBOM メタデータ、finding、VEX、修復レコードの system of record。
- **MinIO**: SBOM と scanner artifact 用 object storage。
- **Frontend**: 台帳、脆弱性、修復、ガバナンス、運用ビュー用の静的ダッシュボード。

## クイックスタート

```bash
cp .env.example .env
docker compose up --build
```

API を使う前にデータベース migration を適用します。

```bash
docker compose run --rm api alembic upgrade head
```

以前の root 実行の `minio/minio` イメージで作成した `minio-data` ボリュームを引き継ぐ場合は、先にスタックを停止し、現在のイメージの非 root ユーザーへ所有者を変更してください (ボリューム名は環境に合わせて変更):

```bash
docker run --rm -v watchtower_minio-data:/data alpine:3 chown -R 65532:65532 /data
```

サービス:

- API: http://localhost:8000
- Frontend: http://localhost:3000
- MinIO: http://localhost:9001

API は `/v1` 配下に namespaced されています。`.env` に `API_TOKEN` を設定し、`Authorization: Bearer <token>` として送信してください。

## 典型的なワークフロー

1. スタックを起動し、migration を実行します。
2. `POST /v1/repositories` でリポジトリを登録するか、`POST /v1/github/sync` で GitHub sync job を enqueue します。
3. `POST /v1/repositories/{repository_id}/scan` でリポジトリスキャンを enqueue します。
4. Worker がアプリケーション検出、SBOM 生成、scanner 実行、artifact 保存、finding 更新を行います。
5. ダッシュボード、finding list、修復キュー、VEX review、運用 health endpoint を確認します。

## 主な API 領域

- `/v1/repositories`, `/v1/applications`, `/v1/technologies`: 台帳と検出済みアプリケーションメタデータ。
- `/v1/jobs`, `/v1/scans`, `/v1/scan-health`: ジョブ実行、スキャン履歴、証跡品質、鮮度。
- `/v1/sboms`, `/v1/components`, `/v1/artifacts`: SBOM、コンポーネント、依存、ライセンス、artifact 追跡。
- `/v1/vulnerabilities`, `/v1/findings`, `/v1/security`: 脆弱性影響、finding lifecycle、secret scan、SAST、exploit intelligence。
- `/v1/vex`, `/v1/exceptions`: 例外と VEX review workflow。
- `/v1/remediation`, `/v1/remediation-actions`, `/v1/ai-fix`, `/v1/auto-merge`: issue 作成、検証、依存更新、AI fix 候補、自動化 guardrail。
- `/v1/dashboard`, `/v1/kpis`, `/v1/operations`, `/v1/governance`, `/v1/rollout`: ダッシュボード指標、運用チェック、owner、rollout readiness、MVP target tracking。
- `/v1/github`, `/v1/integrations`, `/v1/repository-sync`: GitHub sync、webhook、権限、provider health。

## 設定

`.env.example` を `.env` にコピーし、環境に合わせて調整します。重要な設定は次の通りです。

- `DATABASE_URL`: PostgreSQL 接続文字列。
- `API_TOKEN` または `API_TOKENS`: bearer token 認証。`API_TOKENS` はカンマ区切りの `label:token:role` エントリをサポートします。
- `MINIO_ENDPOINT`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, `MINIO_BUCKET`: object storage 設定。
- `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`: 任意の GitHub App integration。
- `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `SMTP_*`: 任意の通知配信チャンネル。
- `WORKER_*` と `SCAN_SCHEDULER_*`: worker timeout、polling、hardening、scheduler behavior。

## ホストフリート

各 Linux ホスト (systemd または OpenRC、apt・dnf・zypper・pacman・apk のいずれか、Python 3.8 以上) の agent が 5 分ごとにタワーへ問い合わせます。タワーは未適用の更新を表示し、更新の適用、古いコードのまま動いているサービスの再起動、必要な場合の OS 再起動を実施できます。

安全側の既定値:

- `FLEET_ACTIONS_ENABLED=false`: ホストは状態を報告するだけで、task は一切渡されません。
- patch policy は無効状態、`scope=security`、`reboot=never` で作成されます。
- タワーが要求できるのは固定の 4 種類の task だけで、コマンドや unit 名は送れません。
- 再起動は、policy とホスト側のローカル設定 (`--allow-reboot`) の両方が許可した場合にのみ実行されます。
- `API_TOKEN` が `change-me` のままで `API_TOKENS` が空の間は、管理系の変更操作を拒否します (503)。

### 有効化の手順

1. `.env` に強い `API_TOKEN` (または `API_TOKENS`) を設定し、`docker compose run --rm api alembic upgrade head` を実行して、`fleet` と `intel` サービスを含むスタックを起動します。
2. リモートホストを管理する場合は、API の前段に TLS リバースプロキシを置いてください。compose は loopback にしか公開せず、agent は loopback 以外では HTTPS を必須とします。ホストのネットワークには `/v1/agent/` だけを公開し、それ以外の管理 API は管理端末からのみ到達できるようにしてください。
3. 一度だけ使える登録 token を発行します (平文はこの応答でしか表示されません)。

   ```bash
   curl -sS -X POST https://tower.example.com/v1/hosts/enrollment-tokens \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     -d '{"label": "web-canary", "host_group": "web", "ring": 0}'
   ```

4. 対象ホストで root として agent を導入し、token は標準入力で渡します。

   ```bash
   sudo agent/install.sh --server-url https://tower.example.com [--ca-file F] [--allow-reboot]
   ```

5. ホストグループの policy を作成します。曜日は 0 (月) から 6、開始は 00:00 UTC からの分数です。

   ```bash
   curl -sS -X POST https://tower.example.com/v1/patch-policies \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     -d '{"name": "web", "host_group": "web", "enabled": true, "scope": "security",
          "window_days": [1, 3], "window_start_minute": 1020, "window_duration_minutes": 180,
          "reboot": "if_required", "max_concurrent": 1, "max_failures": 1, "soak_minutes": 30}'
   ```

6. `FLEET_ACTIONS_ENABLED=true` を設定し、`api` と `fleet` のコンテナを作り直します。

ディストリビューションごとの注意:

- Arch、openSUSE Tumbleweed、Alpine はどの更新がセキュリティ修正かを示さないため、未適用の更新をすべてセキュリティ更新として扱い、`scope=security` でもシステム全体を更新します (Arch の部分更新は安全ではありません)。Tumbleweed は `dup` で更新するためパッケージが削除されることがあり、task の結果に一覧が記録されます。
- openSUSE Leap と SLE は `zypper patch --with-interactive --category security` (this includes kernel patches) でセキュリティパッチを適用します。
- agent には Python 3.8 以上が必要です。Alpine では先に `apk add python3`、Leap 15 では `python311` を導入してください (`libexpat1` も最新にしておくこと)。installer が適切なインタプリタを選びます。
- Arch の更新確認は専用のパッケージデータベースで行い、システム側のデータベースは更新を適用するときにだけ同期します。`.pacnew` と `.apk-new` のファイルはマージせず、件数を task の結果に記録します。
- パッケージのフックや scriptlet (initramfs の生成など) が失敗した場合、手動または `reboot` task でホストが再起動されるまで agent は自動再起動しません。起動関連のファイルを確認してから再起動してください。
- 停電などで適用が中断した場合、apt と dnf では次回の適用時に先にパッケージデータベースを修復します。Arch では更新の途中で電源が落ちると、起動できなくなったりパッケージデータベースが壊れたりすることがあり、手動での復旧が必要です。
- イメージベースのシステム (ルートが読み取り専用の transactional-update、OSTree、NixOS) には対応していません。

まず ring 0 に適用します。上位の ring は、下位の ring の全ホストがオンラインで、かつ作業がないか、成功してから `soak_minutes` 以上経過している場合にのみ進みます。1 つの枠で policy が同じホストを処理するのは 1 回までです。

- 緊急対応: `POST /v1/patch-policies/{id}/run-now` で直ちに枠を開きます (`{"duration_minutes": 180}`)。ring、同時実行数、失敗上限は維持されます。
- `max_failures` に達した policy は停止します。原因を取り除いてから `POST /v1/patch-policies/{id}/resume` を実行してください。
- ホストの廃棄: `POST /v1/hosts/{id}/revoke`。オフラインのホストは、復帰するか revoke されるまで上位 ring を止めます。
- 失敗上限は、直近 24 時間 (かつ最後の resume 以降) に失敗した task を数えます。
- policy の名前以外を変更すると queued の task は取り消され、新しい条件で計画し直されます。
- task の失敗、ホストのオフライン、24 時間 inventory がないホスト (パッチ対象外になります)、policy の停止は Slack/Discord に通知されます。

### 悪用が確認された脆弱性

`intel` サービスは、CISA の KEV (Known Exploited Vulnerabilities) カタログと、修正版を示すデータを取得します。Debian・Ubuntu・Alpine は OSV、Arch は Arch security tracker、Windows は Microsoft の月例リリースを使います。dnf と zypper のホストは、更新の CVE 番号を自分で報告します。外部に送るのは CVE 番号とリリースの年月だけで、ホスト名やパッケージ一覧は送りません。

未適用の更新が KEV の CVE を修正するホストを「露出」と扱います。ダッシュボードと `GET /v1/hosts/{id}` に一覧が出ます (`GET /v1/hosts?kev=true` で絞り込み)。新しい露出は critical で通知します。

- policy の `kev_action` の既定値は `notify` です。`apply` にすると、露出したオンラインのホストがあれば、予定外でも直ちに `window_duration_minutes` の緊急枠を開きます (24 時間に 1 回まで)。緊急枠で適用するのは露出ホストだけです。直近の適用が成功しても露出が残り、再起動待ちでもないホスト (修正版が `scope` の対象外のリポジトリにある場合など) は、新しい CVE が現れるまで緊急枠の対象にしません (通常の枠では引き続き適用します)。`scope`・`restart_services`・`reboot` は policy の設定どおりなので、`reboot=if_required` では時刻を問わず再起動することがあります。ring、同時実行数、失敗上限、`FLEET_ACTIONS_ENABLED` は通常どおり有効です。
- 取得は `KEV_SYNC_ENABLED` (既定 `true`) と `KEV_SYNC_INTERVAL_SECONDS` (既定 21600、3600 以上) で設定します。初回は 300 件ずつ照会するため数時間かかり、終わるまで一覧は不完全です。取得元が 48 時間成功していないと、ダッシュボードに警告が出ます。取得を無効にすると KEV データは off と表示され、露出の判定には取得済みのデータだけを使います。
- 許可書を要求するホストでは、`"windows": null` のルールが許可する場合にのみ緊急 task を実行できます (policy が再起動する場合は `reboot` も含めてください)。そのルールがないと task が失敗し、失敗上限で policy が停止します。
- 更新手順: `alembic upgrade head` を実行し、`intel` サービスを起動して、Linux の agent を入れ直してください (`agent/install.sh`)。新しい agent はソースパッケージと CVE 番号を報告します。古い agent は、パッケージ名とソースパッケージ名が一致する場合しか照合できません。

次は検出できません。0 件は安全の証明ではありません。

- 適用できる更新がない脆弱性 (未修正のもの、導入済みで未反映のもの。後者は「再起動が必要」で確認してください)
- apt・apk・pacman の派生ディストリビューション (Raspbian、Linux Mint、Manjaro など)
- ディストリビューションのパッケージ以外で導入したソフトウェア、Windows 本体以外の Microsoft 製品 (Office、Exchange、.NET など)
- タワーが初めて取得した時点で 13 か月より前に公開されていた Windows の修正
- advisory に CVE 番号がない dnf の更新
- Ubuntu の FIPS・realtime 系パッケージ

### Windows ホスト

Windows 10/11 と Server 2016 以降には、`agent/windows/` の専用 agent を使います (Windows PowerShell 5.1 のみ。Python や追加モジュールは不要)。更新は Windows Update Agent 経由で適用するため、WSUS やグループポリシーの承認設定に従います。**実機の Windows では未検証です** (Linux 上の PowerShell 7 で、Windows 固有の部分を差し替えてテストしています)。そのディレクトリで管理者権限の PowerShell から実行します (token は対話入力または標準入力)。

```powershell
# クライアント版 Windows は既定でスクリプトを実行できません。このウィンドウ (プロセス) に限り許可します。
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1 -ServerUrl https://tower.example.com [-AllowReboot] [-RebootWithActiveUser]
.\install.ps1 -Uninstall
```

- agent は SYSTEM のスケジュールタスク (起動時と 5 分ごと) として `%ProgramFiles%\WatchtowerAgent` から実行されます。設定、資格情報、ログは SYSTEM と Administrators だけがアクセスできる `%ProgramData%\WatchtowerAgent` に置きます。
- `security` の対象は、Security / Critical カテゴリと MSRC 深刻度のある更新、およびウイルス定義です。機能更新、ドライバー、プレビュー、入力を求める更新は適用せず、未適用の件数にも含めないため、手動で適用してください。更新の使用許諾は自動で承諾します。
- 誰かがサインインしている間 (ロック中・切断中を含む) は、`-RebootWithActiveUser` を指定しない限り再起動しません。BitLocker の起動前 PIN があると無人再起動はできません。
- サーバ証明書は Windows の証明書ストアで検証します。プライベート CA は `LocalMachine\Root` に導入してください。HTTP プロキシには対応していません。
- `sysprep` せずに複製した仮想マシンは machine id が同じになり、2 台目の登録は拒否されます (409)。
- 本番で使う前に、使い捨ての仮想マシンで `agent\windows\verify.ps1` を実行してください (既定は読み取りのみ。`-Apply [-Reboot]` は更新を適用し、再起動後は `-Resume`)。Windows Sandbox は使えません。

### 運用者の署名付き許可書

タワーを制御できる者は、ホストをいつ更新し再起動するかも制御できます。許可書はそれを制限します。タワーから到達できないマシンで、あるグループのホストが何を・いつ実行してよいかに署名すると、公開鍵を登録したホストはそれ以外をすべて拒否します。鍵を登録していないホストの動作はこれまでと変わりません。

**更新手順はタワーが先です** (`alembic upgrade head` を実行して `api` と `fleet` を再起動)。次に agent を入れ直し、最後に鍵を登録します。許可書を要求する agent は、許可書を送れない古いタワーからの変更をすべて拒否します。古い agent は許可書を無視します。どのホストが強制しているかは、ダッシュボードの Grant 列で確認できます。

1. オフラインのマシン (Python 3.8 以上と `openssl` がある Linux などの POSIX 環境。`scripts/operator_sign.py` と `agent/watchtower_agent.py` を同じ配置でコピー) で、鍵を一度だけ作成します。パスフレーズは `openssl` が尋ねます。`operator.pem` はタワーにもリポジトリにも置かないでください。
2. ルールを書いて署名します。

```json
[
  {"actions": ["apply_patches", "restart_services"], "scope": "security", "windows": null},
  {"actions": ["apply_patches", "restart_services", "reboot"], "scope": "all",
   "windows": [{"days": [5], "start_minute": 120, "duration_minutes": 180}]}
]
```

```bash
python3 scripts/operator_sign.py keygen --private operator.pem --public operator-key.json
python3 scripts/operator_sign.py grant --private operator.pem --rules rules.json \
  --group web --days 180 --out grant.json
python3 scripts/operator_sign.py show --public operator-key.json grant.json
```

- `actions`: `apply_patches`、`restart_services`、`reboot`。`scope`: `security` または `all`。全体の更新には、`apply_patches` と `all` を持つルールが開いている必要があります。
- `windows`: `null` は常時、それ以外は **UTC** の枠を 20 個まで指定します。`days` は 0 (月) から 6 (日) で、枠が始まる曜日を表します。枠は日をまたげます。
- ルールは足し合わせです。ある操作は、それを含むいずれかのルールが開いている間だけ許可されます。ルールは 20 個まで、`--group` は 50 個まで、`--days` は最大 400 です。
- Arch、openSUSE Tumbleweed、Alpine では `security` の更新が全体の更新になるため (上記参照)、`security` のルールはそれを許可します。

3. `operator-key.json` を信頼できる経路 (タワー経由ではなく) で各ホストに届け、許可書が指定すべきグループと一緒に登録します。グループはタワー上のそのホストのグループと同じにしてください (新規のホストでは通常どおり `--server-url` / `-ServerUrl` も指定します)。

   ```bash
   sudo agent/install.sh --operator-key operator-key.json --grant-group web
   ```

   ```powershell
   .\install.ps1 -OperatorKey .\operator-key.json -GrantGroup web
   ```

   導入済みのホストでは他の設定は保持されます。許可書の要求をやめるには、agent の `config.json` から `operator_keys` と `grant_group` を削除してください。鍵が不正な場合やグループがない場合、agent はエラーで停止します。

4. 許可書をアップロードします (admin token)。一覧は `GET /v1/operator-grants` です。

```bash
curl -sS -X POST https://tower.example.com/v1/operator-grants \
  -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @grant.json
```

タワーは構造だけを確認し、**署名は検証しません**。アップロードが受理されても全ホストが拒否することがあるため、task の結果を確認してください。各 task には、ホストのグループの最新の許可書が付きます。その許可書の期限が 14 日以内になり、要求するホストがグループにある場合、タワーは一度だけ通知します。新しい許可書に署名してアップロードすれば更新できます。

agent は、更新の適用、サービスの再起動、OS の再起動のそれぞれの直前に、許可書が有効でルールが今開いていることを確認します。許可されない task は `no valid operator grant: ...` で失敗し、policy の失敗上限に数えられるため、policy の枠 (と `run-now`) は署名した枠の中に収めてください。長い更新の途中で枠が閉じた場合、更新は最後まで実行し、サービスや OS の再起動は行わずに task の結果へ記録します。inventory の更新に許可書は不要です。署名付き agent リリースの適用 (後述) にも不要です。

**鍵の交換**: 新旧の modulus を 1 つの鍵ファイルに並べ (`{"operator_keys": ["...", "..."]}`、5 個まで)、全ホストに登録します。新しい鍵で署名してアップロードした後、新しい鍵だけのファイルを登録します。紛失・盗難された鍵は、ホスト側でしか削除できません。

**失効**: ルールを `[]` にした許可書に署名してアップロードします。ホストがそれを知るのは task と一緒に受け取ったときです (届けるには `restart_services` task を登録します。task が失敗すれば届いた確認になります)。以後、それより古い許可書はすべて拒否します。乗っ取られたタワーは失効を単に配らないことができ、その場合は古い許可書の期限切れか、ホストから鍵を削除することでしか止まりません。期限は許容できる長さにしてください。

防げること: タワーが侵害されたり admin token が盗まれたりしても、署名した範囲を超える更新・サービス再起動・OS 再起動はできません。防げないこと:

- 署名したルールの範囲内の操作 (枠内でのタイミングの選択、task の繰り返しなど)
- タワーが task や許可書を配らないこと、ホストの報告内容を読むこと
- 新しい許可書をまだ見ていないホストに、有効期限内の古い許可書を渡すこと
- パッケージリポジトリの内容、ホストの root、署名に使うマシンや鍵の侵害

受容している制限: ホストは見た中で最新の許可書を state ファイルに記録するため、そのファイルを失うか agent をアンインストールすると、期限内の古い許可書が再び受理されます。ホストの時計は信頼します (1 日より先の日付の許可書は拒否します)。

### agent の自己更新 (Linux)

Linux ホストは、あなたが署名した新しい agent に自分を置き換えられます。ホスト側で明示的に許可しない限り無効で、タワーはリリースを作ることも改変することもできません。

**有効化**には前節の運用者の公開鍵の登録が必要です。そのため、そのホストではパッチ適用・サービス再起動・OS 再起動にも許可書が必要になります。先にタワーを更新してください (`alembic upgrade head` の後、`api` と `fleet` を再起動)。agent は 0.3.0 以上が必要なので、最初の導入は `install.sh` で行います。

```bash
sudo agent/install.sh --operator-key operator-key.json --grant-group web --allow-self-update
```

取り消すには、agent の `config.json` の `allow_actions` から `update_agent` を削除します。

**リリース**: オフラインのマシンで agent のファイルに署名し、結果を管理者トークンでアップロードします。バージョンはそのファイルの `AGENT_VERSION` の行 (`x.y.z`) なので、リリースのたびに上げてください。

```bash
python3 scripts/operator_sign.py release --private operator.pem \
  --agent agent/watchtower_agent.py --out release.json
python3 scripts/operator_sign.py show --public operator-key.json release.json
curl -sS -X POST https://tower.example.com/v1/agent-releases \
  -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @release.json
```

アップロード済みのリリースは `GET /v1/agent-releases` で一覧できます。タワーは最も高いバージョンを配布します。ファイルは 512 KiB まで。アップロードしたバージョンは変更も取り下げもできないため、より高いバージョンを公開してください。タワーが確認するのはサイズとハッシュのみで、**署名は検証しません**。

**展開**: パッチポリシーに `"update_agent": true` を設定します (`PATCH /v1/patch-policies/{id}`)。通常と `run-now` のウィンドウ (緊急ウィンドウは除く) で、有効化済みかつ古いバージョンのホストを、パッチ適用より先に更新します。ring・soak 時間・同時実行数・失敗上限はパッチ適用と共通です。1 台だけ更新する場合は `POST /v1/hosts/{id}/tasks` に `{"task_type": "update_agent"}` を送ります。許可書は不要で、リリースへの署名が承認にあたります。したがって侵害されたタワーは、あなたが署名したより新しいリリースを有効化済みホストへいつでも配れますが、古いもの・改変したもの・署名のないものは配れません。テスト済みのファイルだけに署名してください。

ホストは署名・サイズ・ハッシュを検証し、新しいファイルを一度試行します (`trial`: 設定を読んで checkin するだけです)。成功した場合のみ、現在のファイルを `/opt/watchtower-agent/watchtower_agent.py.previous` として残し、新しいファイルに差し替えます。結果は次回、新しいファイルが報告します。

**失敗時**: 差し替え前の失敗では古い agent が残り、タスクは理由付きで失敗します。試行に成功した新ファイルがその後動かない場合は結果が届かず、`FLEET_TASK_TIMEOUT_MINUTES` の経過後にタスクが失敗になります。どちらもポリシーの失敗上限に数えます。再開したポリシーは次のウィンドウで同じリリースを再び試すので、先に修正した上位バージョンを公開するか、`update_agent` を `false` にしてください。以前の agent に手動で戻すには次を実行します。

```bash
sudo systemctl stop watchtower-agent.timer    # OpenRC: sudo rc-service watchtower-agent stop
cd /opt/watchtower-agent
sudo cp watchtower_agent.py.previous watchtower_agent.py
sudo systemctl start watchtower-agent.timer   # OpenRC: sudo rc-service watchtower-agent start
```

更新されるのは `watchtower_agent.py` だけです。systemd ユニット、OpenRC スクリプト、`install.sh`、Windows agent は対象外なので、インストーラで更新してください。OpenRC のデーモンは実行のたびに新しいファイルを起動しますが、デーモン自身のループは再起動するまで古いままです。

### 制限

メンテナンスウィンドウは UTC のみです。更新のロールバックはありません。task に署名はなく、完全性は TLS とタワーのデータベースに依存します。task にできることの上限は、運用者の署名付き許可書で定められます。後続の ring には、カナリアで検証した版より新しい版が届くことがあります。agent の自己更新は Linux のみで、対象は agent のファイルだけです。自動ロールバックはありません。

## ローカルチェック

```bash
python -m compileall api worker scripts tests
python -m pytest
```

CI (`.github/workflows/ci.yml`) は Windows agent を Windows PowerShell 5.1 と PowerShell 7 でもテストします。更新の適用や再起動は行いません。
