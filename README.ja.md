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

1. `.env` に強い `API_TOKEN` (または `API_TOKENS`) を設定し、`docker compose run --rm api alembic upgrade head` を実行して、`fleet` サービスを含むスタックを起動します。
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

### 制限

メンテナンスウィンドウは UTC のみです。更新のロールバックはありません。task に署名はなく、完全性は TLS とタワーのデータベースに依存します。後続の ring には、カナリアで検証した版より新しい版が届くことがあります。agent 自身の自動更新はありません。

## ローカルチェック

```bash
python -m compileall api worker scripts tests
python -m pytest
```

CI (`.github/workflows/ci.yml`) は Windows agent を Windows PowerShell 5.1 と PowerShell 7 でもテストします。更新の適用や再起動は行いません。
