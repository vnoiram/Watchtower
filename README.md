# Watchtower Maintenance Platform

日本語版はこちら: [README.ja.md](README.ja.md)

Centralized maintenance platform for GitHub repositories, local folders, and isolated source targets. It tracks repository inventory, applications, jobs, scans, SBOM metadata, components, vulnerabilities, findings, VEX statements, notifications, and remediation actions.

Watchtower is intended for teams that maintain many repositories and need one place to answer questions such as:

- Which repositories and applications are currently in scope?
- Which applications have stale or failed scans?
- Which components, vulnerabilities, and findings affect each application?
- Which vulnerabilities need notification, GitHub issue creation, validation, or closure?
- Which findings were accepted as VEX exceptions, and when should they be reviewed again?

## Features

- **Repository and application inventory**: register GitHub repositories, local folders, and isolated source targets, then detect applications and technology metadata from the source tree.
- **Scheduled and manual scans**: enqueue scans directly or through the scheduler for stale repositories.
- **SBOM and artifact storage**: generate CycloneDX source SBOMs with Syft and store SBOMs, scanner JSON, and logs in MinIO-compatible object storage.
- **Vulnerability and security scanning**: normalize results from OSV-Scanner, Trivy, Grype, Gitleaks, and Semgrep into central findings.
- **Finding lifecycle management**: track open, resolved, stale, duplicated, false-positive, and evidence-gap states across applications.
- **VEX and exception handling**: record non-affected, accepted-risk, and review-needed decisions with expiry and invalidation checks.
- **Remediation workflow**: prepare GitHub issue actions, issue closure actions, remediation validations, dependency update queues, AI fix candidates, and auto-merge eligibility checks.
- **Notifications**: enqueue and deliver finding notifications through configured Slack, Discord, or SMTP channels.
- **Governance and operations dashboards**: expose KPIs, SLA status, scan health, scanner coverage, storage pressure, RBAC review, rollout readiness, and daily/weekly/monthly operational checks.
- **Isolated lane support**: keep GitHub-managed repositories and sensitive local or isolated code paths visible through the same inventory and scan model.
- **Audit logging and token roles**: protect API operations with bearer tokens and record auditable actions.

## Architecture

The local stack is composed of:

- **API**: FastAPI service under `/v1`.
- **Worker**: job runner that clones or copies repositories, detects applications, runs scanners, stores artifacts, and updates findings.
- **Scheduler**: periodic stale-scan enqueuer.
- **PostgreSQL**: system of record for repositories, applications, jobs, scans, SBOM metadata, findings, VEX, and remediation records.
- **MinIO**: object storage for SBOMs and scanner artifacts.
- **Frontend**: static dashboard for inventory, vulnerability, remediation, governance, and operations views.

## Quick Start

```bash
cp .env.example .env
docker compose up --build
```

Apply database migrations before using the API:

```bash
docker compose run --rm api alembic upgrade head
```

Upgrading a `minio-data` volume created by the former root-run `minio/minio` image: stop the stack and hand the files to the non-root user of the current image first (adjust the volume name to your project):

```bash
docker run --rm -v watchtower_minio-data:/data alpine:3 chown -R 65532:65532 /data
```

Services:

- API: http://localhost:8000
- Frontend: http://localhost:3000
- MinIO: http://localhost:9001

The API is namespaced under `/v1`. Set `API_TOKEN` in `.env` and send it as `Authorization: Bearer <token>`.

## Typical Workflow

1. Start the stack and run migrations.
2. Register repositories with `POST /v1/repositories`, or enqueue a GitHub sync job with `POST /v1/github/sync`.
3. Enqueue a repository scan with `POST /v1/repositories/{repository_id}/scan`.
4. Let the worker detect applications, generate SBOMs, run scanners, store artifacts, and update findings.
5. Review the dashboard, finding lists, remediation queues, VEX reviews, and operational health endpoints.

## Notable API Areas

- `/v1/repositories`, `/v1/applications`, `/v1/technologies`: inventory and detected application metadata.
- `/v1/jobs`, `/v1/scans`, `/v1/scan-health`: job execution, scan history, evidence quality, and freshness.
- `/v1/sboms`, `/v1/components`, `/v1/artifacts`: SBOM, component, dependency, license, and artifact tracking.
- `/v1/vulnerabilities`, `/v1/findings`, `/v1/security`: vulnerability impact, finding lifecycle, secret scan, SAST, and exploit-intelligence views.
- `/v1/vex`, `/v1/exceptions`: exception and VEX review workflows.
- `/v1/remediation`, `/v1/remediation-actions`, `/v1/ai-fix`, `/v1/auto-merge`: issue creation, validation, dependency updates, AI fix candidates, and automation guardrails.
- `/v1/dashboard`, `/v1/kpis`, `/v1/operations`, `/v1/governance`, `/v1/rollout`: dashboard metrics, operating checks, ownership, rollout readiness, and MVP target tracking.
- `/v1/github`, `/v1/integrations`, `/v1/repository-sync`: GitHub sync, webhooks, permissions, and provider health.

## Configuration

Copy `.env.example` to `.env` and adjust values for your environment. Important settings include:

- `DATABASE_URL`: PostgreSQL connection string.
- `API_TOKEN` or `API_TOKENS`: bearer token authentication. `API_TOKENS` supports comma-separated `label:token:role` entries.
- `MINIO_ENDPOINT`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, `MINIO_BUCKET`: object storage configuration.
- `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`: optional GitHub App integration.
- `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `SMTP_*`: optional notification delivery channels.
- `WORKER_*` and `SCAN_SCHEDULER_*`: worker timeout, polling, hardening, and scheduler behavior.

## Host Fleet

An agent on each Linux host (systemd or OpenRC; apt, dnf, zypper, pacman or apk; Python 3.8+) polls the tower every five minutes. The tower shows pending updates and can apply them, restart the services left running on old code, and reboot when required.

Safe defaults:

- `FLEET_ACTIONS_ENABLED=false`: hosts report, but no task is ever handed out.
- Patch policies start disabled, with `scope=security` and `reboot=never`.
- The tower can only request four fixed task types; it cannot send commands or unit names.
- A host reboots only if both the policy and the host's local config allow it (`--allow-reboot`).
- Management changes are refused (503) while `API_TOKEN` is still `change-me` and `API_TOKENS` is empty.

### Enabling it

1. Set a strong `API_TOKEN` (or `API_TOKENS`) in `.env`, run `docker compose run --rm api alembic upgrade head`, and start the stack, including the `fleet` and `intel` services.
2. For remote hosts, put a TLS reverse proxy in front of the API: compose binds it to loopback, and agents require HTTPS for anything but loopback. Expose only `/v1/agent/` to the host network; keep the rest of the API (management) reachable from administrator machines only.
3. Create a single-use enrollment token (shown only once):

   ```bash
   curl -sS -X POST https://tower.example.com/v1/hosts/enrollment-tokens \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     -d '{"label": "web-canary", "host_group": "web", "ring": 0}'
   ```

4. On the host, install the agent as root and supply the token on stdin:

   ```bash
   sudo agent/install.sh --server-url https://tower.example.com [--ca-file F] [--allow-reboot]
   ```

5. Create a policy for the host group. Days are 0 (Monday) to 6; the start is in minutes after 00:00 UTC:

   ```bash
   curl -sS -X POST https://tower.example.com/v1/patch-policies \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     -d '{"name": "web", "host_group": "web", "enabled": true, "scope": "security",
          "window_days": [1, 3], "window_start_minute": 1020, "window_duration_minutes": 180,
          "reboot": "if_required", "max_concurrent": 1, "max_failures": 1, "soak_minutes": 30}'
   ```

6. Set `FLEET_ACTIONS_ENABLED=true` and recreate the `api` and `fleet` containers.

Distribution notes:

- Arch, openSUSE Tumbleweed and Alpine do not say which updates fix security issues: every pending update counts as one, and `scope=security` upgrades the whole system (a partial upgrade is not safe on Arch). Tumbleweed upgrades with `dup`, which may remove packages; the task result lists them.
- openSUSE Leap and SLE apply security patches with `zypper patch --with-interactive --category security` (this includes kernel patches).
- The agent needs Python 3.8 or later: on Alpine `apk add python3` first, on Leap 15 install `python311` (keep `libexpat1` updated). The installer picks a suitable interpreter.
- Arch updates are checked against a private copy of the package database, so the system one is only synced when an upgrade runs. `.pacnew` and `.apk-new` files are counted in the task result, not merged.
- When a package hook or scriptlet fails (an initramfs build, for instance), the agent does not reboot automatically until the host has been rebooted by hand or by a `reboot` task, so check the boot files first.
- After a run that was cut off (for example by a power failure), the next one on apt or dnf first repairs the package database. A power failure in the middle of an Arch upgrade can leave the machine unbootable or its package database damaged; that needs manual repair.
- Image-based systems (transactional-update with a read-only root, OSTree, NixOS) are not supported.

Ring 0 is patched first; a higher ring follows only after every lower-ring host is online and either has nothing to do or succeeded at least `soak_minutes` ago. Each policy runs at most once per host per window.

- Urgent fix: `POST /v1/patch-policies/{id}/run-now` opens a window immediately (`{"duration_minutes": 180}`). Rings, concurrency and the failure limit still apply.
- A policy that reaches `max_failures` is halted. Fix the cause, then `POST /v1/patch-policies/{id}/resume`.
- Retiring a host: `POST /v1/hosts/{id}/revoke`. An offline host holds back higher rings until it returns or is revoked.
- The failure limit counts tasks that failed in the last 24 hours (since the last resume).
- Changing a policy (other than its name) cancels its queued tasks; they are planned again under the new terms.
- Notifications (Slack/Discord) are sent for failed tasks, offline hosts, hosts without an inventory for 24 hours (they are not patched) and halted policies.

### Actively exploited vulnerabilities

The `intel` service downloads CISA's Known Exploited Vulnerabilities (KEV) catalogue and the data that says which versions fix them: OSV for Debian, Ubuntu and Alpine, the Arch security tracker, and Microsoft's monthly releases for Windows. dnf and zypper hosts report the CVE ids of their updates themselves. Only CVE ids and release months are sent out; host names and package lists never are.

A host is **exposed** when an update it has not yet applied fixes a KEV entry. The dashboard and `GET /v1/hosts/{id}` list them (`GET /v1/hosts?kev=true` filters), and each new one raises a critical notification.

- A policy's `kev_action` is `notify` by default. With `apply`, an exposed, online host opens an urgent window of `window_duration_minutes` immediately, outside the schedule, at most once in 24 hours. Only exposed hosts are patched in it. A host whose last successful patch run left the exposure in place, with no reboot pending (the fix is in a repository that `scope` leaves out, say), is not patched urgently again until a new CVE appears on it; regular windows still cover it. `scope`, `restart_services` and `reboot` still apply, so with `reboot=if_required` a reboot can happen at any time of day. Rings, concurrency, the failure limit and `FLEET_ACTIONS_ENABLED` apply as usual.
- `KEV_SYNC_ENABLED` (default `true`) and `KEV_SYNC_INTERVAL_SECONDS` (default 21600, at least 3600) control the downloads. The first run works through the catalogue in batches of 300 lookups, which takes a few hours; until then the lists are incomplete. The dashboard warns when a feed has not worked for 48 hours, and shows the KEV data as off when the downloads are disabled; exposures then rest on whatever was downloaded before.
- Hosts that require operator grants run urgent tasks only if a rule with `"windows": null` permits them (with `reboot` too when the policy may reboot). Without one the tasks fail and the failure limit halts the policy.
- Upgrading: run `alembic upgrade head`, start the `intel` service, and reinstall the Linux agents (`agent/install.sh`), which now report source packages and CVE ids. Older agents are only matched where the package name equals the source package name.

Not detected, so a count of zero is not proof of safety:

- vulnerabilities without a pending update: unfixed ones, and ones already installed but not yet active (see "reboot required");
- derivative distributions (Raspbian, Linux Mint, Manjaro and the like) on apt, apk and pacman;
- software not installed from the distribution's packages, and Windows products other than Windows itself (Office, Exchange, .NET, ...);
- Windows fixes released more than 13 months before the tower first read them;
- dnf updates whose advisory names no CVE;
- Ubuntu FIPS and realtime package streams.

### Windows hosts

Windows 10/11 and Server 2016 or later are served by a separate agent in `agent/windows/` (Windows PowerShell 5.1, no Python or modules). It installs software updates through the Windows Update Agent, so WSUS and Group Policy approvals still apply. **It has not been run on real Windows yet**: it is tested with PowerShell 7 on Linux with the Windows parts faked. From an elevated PowerShell in that directory (the token is prompted for, or read from stdin):

```powershell
# Windows clients block scripts by default; this lifts that for the current window only.
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1 -ServerUrl https://tower.example.com [-AllowReboot] [-RebootWithActiveUser]
.\install.ps1 -Uninstall
```

- The agent runs as a SYSTEM scheduled task (at startup and every five minutes) from `%ProgramFiles%\WatchtowerAgent`; its config, credential and log are in `%ProgramData%\WatchtowerAgent`, open to SYSTEM and Administrators only.
- `security` covers the Security and Critical categories and updates with an MSRC severity, plus antivirus definitions. Feature updates, drivers, previews and updates that ask for input are never installed and are not counted as pending, so install those by hand. Update licence terms are accepted automatically.
- While someone is signed in (even locked or disconnected) the machine is not rebooted unless `-RebootWithActiveUser` was given. A BitLocker pre-boot PIN blocks unattended reboots.
- Server certificates are checked against the Windows certificate store; import a private CA into `LocalMachine\Root`. HTTP proxies are not supported.
- Virtual machines cloned without `sysprep` share one machine id: enrolling the second one is refused (409).
- Before relying on it, run `agent\windows\verify.ps1` in a disposable virtual machine (read-only by default, `-Apply [-Reboot]` installs updates, then `-Resume`). Windows Sandbox is not suitable.

### Signed operator grants

Whoever controls the tower controls when its hosts are patched and rebooted. A grant limits that: you sign, on a machine the tower cannot reach, what the hosts of a group may do and when, and a host with your public key pinned refuses everything else. Hosts without a pinned key behave as before.

**Upgrade order: the tower first** (`alembic upgrade head`, then restart `api` and `fleet`), then reinstall the agents, then pin the key. An agent that requires grants refuses every change ordered by a tower too old to send them, and an older agent ignores grants altogether. The Grant column of the dashboard shows which hosts enforce them.

1. On the offline machine (Linux or another POSIX system with Python 3.8+ and `openssl`, and a copy of `scripts/operator_sign.py` and `agent/watchtower_agent.py` in the same layout), create the key once. `openssl` asks for a passphrase. Keep `operator.pem` off the tower and out of any repository.
2. Write the rules and sign them:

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

- `actions`: `apply_patches`, `restart_services`, `reboot`. `scope`: `security` or `all`; a full upgrade needs an open rule with `apply_patches` and `all`.
- `windows`: `null` for always, otherwise up to 20 windows in **UTC**. `days` are 0 (Monday) to 6 (Sunday) and name the day on which a window starts; it may run past midnight.
- Rules add up: an action is allowed while any rule that names it is open. Up to 20 rules and 50 `--group` options; `--days` is at most 400.
- On Arch, openSUSE Tumbleweed and Alpine a `security` upgrade is a full upgrade (see above), so a `security` rule permits exactly that there.

3. Bring `operator-key.json` to each host by a channel you trust (not through the tower), and pin it together with the group that grants must name, which should be the host's group on the tower (on a new host, add `--server-url` / `-ServerUrl` as usual):

   ```bash
   sudo agent/install.sh --operator-key operator-key.json --grant-group web
   ```

   ```powershell
   .\install.ps1 -OperatorKey .\operator-key.json -GrantGroup web
   ```

   On an installed host the other settings are kept. To stop requiring grants, remove `operator_keys` and `grant_group` from the agent's `config.json`. An invalid key or a missing group stops the agent with an error.

4. Upload the grant (admin token). `GET /v1/operator-grants` lists them.

```bash
curl -sS -X POST https://tower.example.com/v1/operator-grants \
  -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @grant.json
```

The tower checks only the structure, **not the signature**: an accepted upload can still be refused by every host, so look at the task results. The newest grant of a host's group is sent with each task. The tower notifies once when that grant expires within 14 days and a host of the group requires it; renew by signing and uploading a new one.

Before each update, service restart and reboot the agent checks that the grant is still valid and that a rule is open now. A task that is not permitted fails with `no valid operator grant: ...` and counts towards the policy's failure limit, so keep policy windows (and `run-now`) inside the signed ones. When a window closes during a long upgrade, the upgrade finishes but the restart or reboot is skipped and noted in the task result. Refreshing the inventory needs no grant, and neither does installing a signed agent release (below).

**Rotation**: list the old and the new modulus in one key file (`{"operator_keys": ["...", "..."]}`, at most 5), pin it on every host, sign and upload with the new key, then pin a file with the new key alone. A lost or stolen key can only be removed on the hosts.

**Revocation**: sign a grant with the rules `[]` and upload it. A host learns of it only when it receives it with a task (queue a `restart_services` task to deliver it; the task fails, which is the confirmation). From then on it refuses every older grant. A tower that has been taken over can simply withhold the revocation, and then only the expiry date of the old grant, or removing the key from the host, ends it. Sign for no longer than you can accept.

What this protects against: a compromised tower or stolen admin token can no longer patch, restart or reboot outside what you signed. What it does not protect against:

- anything inside the signed rules, such as choosing the moment within a window or repeating a task;
- a tower that withholds tasks or grants, or reads what hosts report;
- a host that has not seen a newer grant being given an older one that is still valid;
- the contents of the package repositories, root on the host, or a compromised signing machine or key.

Accepted limits: a host remembers the newest grant it has seen in its state file, so after that file is lost or the agent is uninstalled, an older grant that has not expired is accepted again. The host's clock is trusted (a grant dated more than a day ahead is refused).

### Agent self-updates (Linux)

A Linux host can replace its agent with a newer one that you signed. It is off unless the host opted in, and the tower can neither create nor alter a release.

**Opting in** needs the pinned operator key of the section above, so the host also requires grants for patching, restarts and reboots. Upgrade the tower first (`alembic upgrade head`, then restart `api` and `fleet`). The agent must be 0.3.0 or newer, so the first installation of it is done with `install.sh`:

```bash
sudo agent/install.sh --operator-key operator-key.json --grant-group web --allow-self-update
```

To revoke it, remove `update_agent` from `allow_actions` in the agent's `config.json`.

**Releasing**: on the offline machine, sign the agent file and upload the result with an admin token. The version is the `AGENT_VERSION` line of that file (`x.y.z`), so raise it for every release.

```bash
python3 scripts/operator_sign.py release --private operator.pem \
  --agent agent/watchtower_agent.py --out release.json
python3 scripts/operator_sign.py show --public operator-key.json release.json
curl -sS -X POST https://tower.example.com/v1/agent-releases \
  -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @release.json
```

`GET /v1/agent-releases` lists the uploaded releases. The tower serves the highest version. A file may be up to 512 KiB, and an uploaded version cannot be changed or withdrawn: publish a higher one instead. The tower checks the size and hash, **not the signature**.

**Rolling out**: set `"update_agent": true` on a patch policy (`PATCH /v1/patch-policies/{id}`). In its regular and `run-now` windows, never in urgent ones, opted-in hosts running an older version are updated before they are patched, with the same rings, soak time, concurrency and failure limit. A single host can be updated with `POST /v1/hosts/{id}/tasks` and `{"task_type": "update_agent"}`. No grant is needed: your signature on the release is the approval. A compromised tower can therefore give opted-in hosts a newer release you signed at any time, but not an older, altered or unsigned one. Sign only files you have tested.

The host verifies the signature, size and hash, and runs the new file once (`trial`: it reads the configuration and checks in, nothing else). Only then does it keep the current file as `/opt/watchtower-agent/watchtower_agent.py.previous` and swap in the new one. The next run of the new file reports the result.

**On failure** before the swap, the old agent stays and the task fails with the reason. If the new file passes the trial but then does not run, no result arrives and the task fails after `FLEET_TASK_TIMEOUT_MINUTES`. Either way the failure counts towards the policy's limit. A resumed policy tries the same release again in its next window, so first publish a fixed, higher version or set `update_agent` to `false`. To restore the previous agent by hand:

```bash
sudo systemctl stop watchtower-agent.timer    # OpenRC: sudo rc-service watchtower-agent stop
cd /opt/watchtower-agent
sudo cp watchtower_agent.py.previous watchtower_agent.py
sudo systemctl start watchtower-agent.timer   # OpenRC: sudo rc-service watchtower-agent start
```

Only `watchtower_agent.py` is updated. The systemd units, the OpenRC script, `install.sh` and the Windows agent are not: upgrade those by running the installer. The OpenRC daemon starts the new file for every run but keeps its own loop until it is restarted.

### Limits

Maintenance windows are UTC only. Updates are not rolled back. Tasks are not signed, so their integrity rests on TLS and the tower database; signed operator grants bound what a task can do. Later rings may receive newer package versions than the canary tested. Agent self-updates are Linux only, cover only the agent file and do not roll back by themselves.

## Local Checks

```bash
python -m compileall api worker scripts tests
python -m pytest
```

CI (`.github/workflows/ci.yml`) also tests the Windows agent on Windows PowerShell 5.1 and PowerShell 7; it never installs updates or restarts anything.
