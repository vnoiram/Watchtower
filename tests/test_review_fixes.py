import json
import logging
import re
import shutil
import subprocess
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from api.app import schemas
from api.app.config import Settings, get_settings
from api.app.database import Base, get_db
from api.app.main import app as api_app
from api.app.models import (
    Application,
    ApplicationType,
    Finding,
    FindingStatus,
    Job,
    JobStatus,
    JobType,
    Notification,
    Repository,
    RepositoryProvider,
    Scan,
    Severity,
    SourceClassification,
    TriggerType,
)
from api.app.services.jobs import enqueue_job, reclaim_stale_jobs
from api.app.services.scanner import NormalizedFinding, normalize_osv_results
from api.app.services.vulnerabilities import upsert_findings
from worker import runner

AUTH = {"Authorization": "Bearer operator-secret"}
ROOT = Path(__file__).parents[1]


@pytest.fixture
def sessions() -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def client(sessions: sessionmaker[Session]) -> Iterator[TestClient]:
    def override_get_db():
        with sessions() as db:
            yield db

    api_app.dependency_overrides[get_db] = override_get_db
    api_app.dependency_overrides[get_settings] = lambda: Settings(
        api_tokens="operator-user:operator-secret:operator"
    )
    try:
        with TestClient(api_app) as test_client:
            yield test_client
    finally:
        api_app.dependency_overrides.clear()


@pytest.fixture
def worker_db(monkeypatch: pytest.MonkeyPatch, sessions: sessionmaker[Session]):
    monkeypatch.setattr(runner, "SessionLocal", sessions)
    monkeypatch.setattr(runner, "get_settings", lambda: Settings())
    return sessions


def _repo(**values) -> Repository:
    defaults = {
        "provider": RepositoryProvider.local,
        "owner": "local",
        "name": "demo",
        "source_classification": SourceClassification.private,
        "archived": False,
        "fork": False,
        "topics": [],
    }
    return Repository(**{**defaults, **values})


def _queue_job(sessions: sessionmaker[Session], **values) -> Job:
    with sessions() as db:
        job = enqueue_job(db, values.pop("job_type", JobType.scan), **values)
        db.commit()
        return job


def _job(sessions: sessionmaker[Session], job_id) -> Job:
    with sessions() as db:
        return db.get(Job, job_id)


# R1


def _osv_payload(packages: list[dict]) -> dict:
    return {"results": [{"source": {"path": "lock", "type": "lockfile"}, "packages": packages}]}


def test_osv_real_output_shape_severity_and_fixed_version() -> None:
    payload = _osv_payload(
        [
            {
                "package": {"name": "Jinja2", "version": "2.4.1", "ecosystem": "PyPI"},
                "vulnerabilities": [
                    {
                        "id": "GHSA-aaaa",
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
                        "database_specific": {"severity": "LOW"},
                        "affected": [
                            {
                                "package": {"name": "other", "ecosystem": "PyPI"},
                                "ranges": [{"events": [{"fixed": "9.9.9"}]}],
                            },
                            {
                                "package": {"name": "jinja2", "ecosystem": "PyPI"},
                                "ranges": [
                                    {"type": "GIT", "events": [{"fixed": "abc123"}]},
                                    {"type": "ECOSYSTEM", "events": [{"fixed": "2.11.3"}]},
                                ],
                            },
                        ],
                    },
                    {"id": "GHSA-bbbb", "database_specific": {"severity": "MODERATE"}},
                ],
                "groups": [
                    {"ids": ["GHSA-aaaa"], "max_severity": "9.8"},
                    {"ids": ["GHSA-bbbb"], "max_severity": ""},
                ],
            }
        ]
    )

    first, second = normalize_osv_results(payload)

    assert first.severity == Severity.critical
    assert first.fixed_version == "2.11.3"
    assert first.purl == "pkg:pypi/jinja2@2.4.1"
    assert second.severity == Severity.medium
    assert second.fixed_version is None


@pytest.mark.parametrize(
    ("score", "expected"),
    [("7.0", Severity.high), ("4.0", Severity.medium), ("0.1", Severity.low)],
)
def test_osv_group_score_thresholds(score: str, expected: Severity) -> None:
    payload = _osv_payload(
        [
            {
                "package": {"name": "a", "version": "1", "ecosystem": "npm"},
                "vulnerabilities": [{"id": "X"}],
                "groups": [{"ids": ["X"], "max_severity": score}],
            }
        ]
    )
    assert normalize_osv_results(payload)[0].severity == expected


@pytest.mark.parametrize(
    ("ecosystem", "name", "version", "purl"),
    [
        ("crates.io", "serde", "1.0.0", "pkg:cargo/serde@1.0.0"),
        ("Go", "github.com/a/b", "1.2.3", "pkg:golang/github.com/a/b@v1.2.3"),
        ("Packagist", "vendor/pkg", "1.0.0", "pkg:composer/vendor/pkg@1.0.0"),
        ("RubyGems", "rails", "7.0.0", "pkg:gem/rails@7.0.0"),
        ("Maven", "org.example:lib", "1.0", "pkg:maven/org.example/lib@1.0"),
        ("npm", "@scope/pkg", "1.0.0", "pkg:npm/%40scope/pkg@1.0.0"),
    ],
)
def test_osv_purl_types(ecosystem: str, name: str, version: str, purl: str) -> None:
    payload = _osv_payload(
        [
            {
                "package": {"name": name, "version": version, "ecosystem": ecosystem},
                "vulnerabilities": [{"id": "X"}],
            }
        ]
    )
    assert normalize_osv_results(payload)[0].purl == purl


# R2, R9


def _fake_process(monkeypatch: pytest.MonkeyPatch, code: int, stdout: str) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake(args, **_):
        calls.append(args)
        return subprocess.CompletedProcess(args, code, stdout, "boom")

    monkeypatch.setattr(runner, "run_command", fake)
    return calls


def test_osv_exit_one_returns_findings(monkeypatch, tmp_path: Path) -> None:
    _fake_process(monkeypatch, 1, '{"results": [{"packages": []}]}')
    assert runner.run_osv_scanner(tmp_path, tmp_path / "o.json") == {"results": [{"packages": []}]}


def test_osv_exit_128_is_empty_success(monkeypatch, tmp_path: Path) -> None:
    _fake_process(monkeypatch, 128, "")
    output = tmp_path / "o.json"
    assert runner.run_osv_scanner(tmp_path, output) == {"results": []}
    assert json.loads(output.read_text()) == {"results": []}


@pytest.mark.parametrize("code", [2, 127, 129])
def test_osv_other_exit_codes_fail(monkeypatch, tmp_path: Path, code: int) -> None:
    _fake_process(monkeypatch, code, '{"results": []}')
    with pytest.raises(RuntimeError, match="osv-scanner failed"):
        runner.run_osv_scanner(tmp_path, tmp_path / "o.json")


def test_gitleaks_redacts_secrets(monkeypatch, tmp_path: Path) -> None:
    calls = _fake_process(monkeypatch, 0, "[]")
    runner.run_gitleaks(tmp_path, tmp_path / "o.json")
    assert "--redact" in calls[0]


# R3, R4


def _app_and_scans(db: Session) -> tuple[Application, list[Scan]]:
    repo = _repo()
    db.add(repo)
    db.flush()
    application = Application(
        repository_id=repo.id, name="demo", path=".", application_type=ApplicationType.api
    )
    db.add(application)
    db.flush()
    scans = [Scan(application_id=application.id, trigger_type=TriggerType.manual) for _ in range(3)]
    db.add_all(scans)
    db.flush()
    return application, scans


def _normalized(severity: Severity = Severity.high) -> NormalizedFinding:
    return NormalizedFinding(
        source="osv",
        vulnerability_id="GHSA-1",
        package_name="demo",
        package_version="1",
        ecosystem="PyPI",
        purl="pkg:pypi/demo@1",
        severity=severity,
    )


@pytest.mark.parametrize(
    "status",
    [
        FindingStatus.accepted_risk,
        FindingStatus.false_positive,
        FindingStatus.triaged,
        FindingStatus.in_progress,
    ],
)
def test_rescan_preserves_triage_decision(sessions, status: FindingStatus) -> None:
    with sessions() as db:
        application, scans = _app_and_scans(db)
        upsert_findings(db, application, scans[0], [_normalized(Severity.low)])
        finding = db.scalar(select(Finding))
        finding.status = status
        db.flush()

        result = upsert_findings(db, application, scans[1], [_normalized(Severity.critical)])

        assert finding.status == status
        assert finding.severity == Severity.critical
        assert finding.last_seen_scan_id == scans[1].id
        assert result.notification_finding_ids == []


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (FindingStatus.open, FindingStatus.resolved),
        (FindingStatus.triaged, FindingStatus.resolved),
        (FindingStatus.in_progress, FindingStatus.resolved),
        (FindingStatus.accepted_risk, FindingStatus.accepted_risk),
        (FindingStatus.false_positive, FindingStatus.false_positive),
    ],
)
def test_missing_findings_resolution(sessions, status, expected) -> None:
    with sessions() as db:
        application, scans = _app_and_scans(db)
        upsert_findings(db, application, scans[0], [_normalized()])
        finding = db.scalar(select(Finding))
        finding.status = status
        db.flush()

        upsert_findings(db, application, scans[1], [], resolved_sources={"osv"})

        assert finding.status == expected


# R5, R6


def test_running_state_is_committed_before_handling(worker_db, monkeypatch) -> None:
    job = _queue_job(worker_db)
    seen = []

    def handle(db: Session, _: Job) -> None:
        db.rollback()
        row = _job(worker_db, job.id)
        seen.append((row.status, row.attempts))

    monkeypatch.setattr(runner, "handle_job", handle)
    runner.work_once("w1")

    assert seen == [(JobStatus.running, 1)]
    assert _job(worker_db, job.id).status == JobStatus.succeeded


def test_database_error_in_job_marks_failure_and_does_not_raise(worker_db, monkeypatch) -> None:
    job = _queue_job(worker_db, max_attempts=1)

    def handle(db: Session, _: Job) -> None:
        db.add(Job(id=job.id, job_type=JobType.scan))
        db.flush()

    monkeypatch.setattr(runner, "handle_job", handle)

    assert runner.work_once("w1") is True
    row = _job(worker_db, job.id)
    assert (row.status, row.attempts) == (JobStatus.failed, 1)


def test_commit_error_after_success_marks_job_failed(worker_db, monkeypatch) -> None:
    job = _queue_job(worker_db)

    def handle(db: Session, _: Job) -> None:
        db.add(Job(id=job.id, job_type=JobType.scan))

    monkeypatch.setattr(runner, "handle_job", handle)
    runner.work_once("w1")

    row = _job(worker_db, job.id)
    assert row.status == JobStatus.queued
    assert row.attempts == 1
    assert "could not persist" in row.last_error


def test_partial_work_persists_on_ordinary_failure(worker_db, monkeypatch) -> None:
    job = _queue_job(worker_db)

    def handle(db: Session, _: Job) -> None:
        db.add(_repo(name="partial"))
        raise RuntimeError("scan failed\x00")

    monkeypatch.setattr(runner, "handle_job", handle)
    runner.work_once("w1")

    with worker_db() as db:
        assert db.scalar(select(Repository.name)) == "partial"
    assert _job(worker_db, job.id).last_error == "scan failed"


def test_status_is_discarded_when_ownership_is_lost(worker_db, monkeypatch, caplog) -> None:
    job = _queue_job(worker_db)

    def handle(db: Session, _: Job) -> None:
        db.execute(text("UPDATE jobs SET locked_by = 'w2'"))
        db.commit()

    monkeypatch.setattr(runner, "handle_job", handle)
    with caplog.at_level(logging.WARNING):
        runner.work_once("w1")

    row = _job(worker_db, job.id)
    assert (row.status, row.locked_by) == (JobStatus.running, "w2")
    assert "status discarded" in caplog.text


def test_reclaim_requeues_or_fails_stale_jobs_only(sessions) -> None:
    now = datetime.now(timezone.utc)
    with sessions() as db:
        jobs = [
            Job(job_type=JobType.scan, status=JobStatus.running, attempts=a, locked_at=at)
            for a, at in [(1, now - timedelta(hours=7)), (3, now - timedelta(hours=7)), (1, now)]
        ]
        db.add_all(jobs)
        db.commit()

        assert reclaim_stale_jobs(db, 21600) == 2
        db.commit()

    assert [_job(sessions, j.id).status for j in jobs] == [
        JobStatus.queued,
        JobStatus.failed,
        JobStatus.running,
    ]
    assert "lease expired" in _job(sessions, jobs[1].id).last_error


def test_work_once_reclaims_before_locking(worker_db, monkeypatch) -> None:
    with worker_db() as db:
        job = Job(
            job_type=JobType.scan,
            status=JobStatus.running,
            attempts=3,
            locked_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        db.add(job)
        db.commit()

    assert runner.work_once("w1") is False
    assert _job(worker_db, job.id).status == JobStatus.failed


def test_scan_job_renews_lease_after_each_application(worker_db, monkeypatch, tmp_path) -> None:
    with worker_db() as db:
        repo = _repo()
        db.add(repo)
        db.commit()
    job = _queue_job(worker_db, repository_id=repo.id)
    stale = datetime.now(timezone.utc) - timedelta(days=1)
    leases = []

    def fake_scan(db: Session, *_, **__) -> bool:
        leases.append(db.scalar(select(Job.locked_at)))
        db.execute(text("UPDATE jobs SET locked_at = :at"), {"at": stale.replace(tzinfo=None)})
        return True

    monkeypatch.setattr(runner, "clone_repository", lambda *_: tmp_path)
    monkeypatch.setattr(runner, "upsert_detected_applications", lambda *_: [object(), object()])
    monkeypatch.setattr(runner, "ArtifactStore", lambda *_: None)
    monkeypatch.setattr(runner, "scan_application", fake_scan)
    runner.work_once("w1")

    assert len(leases) == 2
    assert leases[1].replace(tzinfo=None) > stale.replace(tzinfo=None) + timedelta(hours=23)
    assert _job(worker_db, job.id).status == JobStatus.succeeded


def test_notification_retry_does_not_resend(worker_db, monkeypatch) -> None:
    with worker_db() as db:
        db.add_all(
            [
                Notification(channel="slack", subject=name, body="b", status="queued")
                for name in ("first", "second")
            ]
        )
        db.commit()
    job = _queue_job(worker_db, job_type=JobType.notification)
    sent: list[str] = []

    def deliver(notification: Notification, **_) -> None:
        if sent and "failed-once" not in sent:
            sent.append("failed-once")
            raise RuntimeError("webhook down")
        sent.append(notification.subject)
        notification.status = "sent"

    monkeypatch.setattr(runner, "deliver_notification", deliver)
    runner.work_once("w1")
    with worker_db() as db:
        db.get(Job, job.id).run_after = datetime.now(timezone.utc)
        db.commit()
    runner.work_once("w1")

    delivered = [item for item in sent if item != "failed-once"]
    assert sorted(delivered) == ["first", "second"]
    assert _job(worker_db, job.id).status == JobStatus.succeeded


def test_main_loop_survives_database_errors(monkeypatch) -> None:
    calls = []

    def fake_work_once(_: str) -> bool:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database is down")
        raise KeyboardInterrupt

    monkeypatch.setattr(runner, "work_once", fake_work_once)
    monkeypatch.setattr(runner.time, "sleep", lambda _: None)

    with pytest.raises(KeyboardInterrupt):
        runner.main()
    assert len(calls) == 2


# R8


def test_compose_publishes_on_loopback_only() -> None:
    compose = Path(__file__).parents[1].joinpath("docker-compose.yml").read_text()
    published = [line.strip() for line in compose.splitlines() if line.strip().startswith('- "')]
    assert published and all(line.startswith('- "127.0.0.1:') for line in published)


# R10, R11, R12


@pytest.mark.parametrize("path", ["repositories", "applications", "jobs", "scans", "findings"])
def test_invalid_cursor_is_bad_request(client: TestClient, path: str) -> None:
    for cursor in ("not-a-cursor", "bm9waXBl", "%ff"):
        response = client.get(f"/v1/{path}", params={"cursor": cursor}, headers=AUTH)
        assert response.status_code == 400
        assert response.json()["title"] == "Bad Request"


def test_limit_is_clamped_and_no_rows_are_dropped(client: TestClient, sessions) -> None:
    with sessions() as db:
        db.add_all([_repo(name=f"r{index}") for index in range(101)])
        db.commit()

    first = client.get("/v1/repositories", params={"limit": 500}, headers=AUTH).json()
    rest = client.get(
        "/v1/repositories",
        params={"limit": 500, "cursor": first["next_cursor"]},
        headers=AUTH,
    ).json()
    assert (len(first["items"]), len(rest["items"])) == (100, 1)
    for limit in (0, -5):
        page = client.get("/v1/repositories", params={"limit": limit}, headers=AUTH).json()
        assert len(page["items"]) == 1
        assert page["next_cursor"]


def test_non_ascii_token_is_unauthorized(client: TestClient) -> None:
    response = client.get(
        "/v1/repositories", headers={"Authorization": "Bearer tökén".encode("latin-1")}
    )
    assert response.status_code == 401


# R13


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc",
        "ext::sh -c id",
        "/srv/repo",
        "--upload-pack=id",
        "ssh://-oProxyCommand=id/x",
        "git://example.com/a",
        "git@-host:path",
    ],
)
def test_clone_rejects_unsafe_urls(monkeypatch, tmp_path: Path, url: str) -> None:
    calls = _fake_process(monkeypatch, 0, "")
    with pytest.raises(RuntimeError, match="repository url must be"):
        runner.clone_repository(_repo(url=url), tmp_path)
    assert calls == []


@pytest.mark.parametrize(
    "url",
    ["https://example.com/a.git", "ssh://git@example.com/a", "git@example.com:org/a.git"],
)
def test_clone_separates_url_and_restricts_git(monkeypatch, tmp_path: Path, url: str) -> None:
    captured = {}

    def fake(args, **kwargs):
        captured["args"], captured["env"] = args, kwargs["env"]
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(runner, "run_command", fake)
    runner.clone_repository(_repo(url=url), tmp_path)

    assert captured["args"][-3:] == ["--", url, str(tmp_path / "demo")]
    assert captured["env"] == {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https:http:ssh",
    }


def test_clone_error_hides_url_credentials(monkeypatch, tmp_path: Path) -> None:
    def fake(args, **_):
        return subprocess.CompletedProcess(
            args, 128, "", "fatal: unable to access 'https://user:p@ss@example.com/a/'"
        )

    monkeypatch.setattr(runner, "run_command", fake)
    with pytest.raises(RuntimeError) as error:
        runner.clone_repository(_repo(url="https://user:p@ss@example.com/a"), tmp_path)
    assert "p@ss" not in str(error.value) and "user" not in str(error.value)
    assert "https://***@example.com/a/" in str(error.value)


@pytest.mark.parametrize("name", ["", ".", "..", "-x", "a/b", "a\\b", "a\0b"])
def test_unsafe_repository_names_are_rejected(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError):
        schemas.RepositoryCreate(provider="local", owner="o", name=name)
    with pytest.raises(RuntimeError, match="safe path segment"):
        runner.clone_repository(_repo(name=name, local_path=str(tmp_path)), tmp_path)


def test_stored_unsafe_names_still_serialize(client: TestClient, sessions) -> None:
    with sessions() as db:
        db.add(_repo(name="a/b"))
        db.commit()
    response = client.get("/v1/repositories", headers=AUTH)
    assert response.json()["items"][0]["name"] == "a/b"


def test_local_copy_keeps_symlinks_and_honours_roots(monkeypatch, tmp_path: Path) -> None:
    secret = tmp_path / "secret"
    secret.write_text("outside")
    source = tmp_path / "allowed" / "src"
    source.mkdir(parents=True)
    (source / "link").symlink_to(secret)
    monkeypatch.setattr(
        runner,
        "get_settings",
        lambda: Settings(worker_local_path_roots=f" {tmp_path / 'allowed'} ,/nonexistent"),
    )

    target = runner.clone_repository(_repo(local_path=str(source)), tmp_path / "work")
    assert (target / "link").is_symlink()

    for outside in (str(tmp_path), f"{source}/../.."):
        with pytest.raises(RuntimeError, match="WORKER_LOCAL_PATH_ROOTS"):
            runner.clone_repository(_repo(local_path=outside), tmp_path / "other")
    shutil.rmtree(target)


# R14


@pytest.mark.parametrize("repository_id", ["not-a-uuid", str(uuid4())])
def test_scan_of_unknown_repository_is_not_found(client, sessions, repository_id) -> None:
    response = client.post(f"/v1/repositories/{repository_id}/scan", headers=AUTH)
    assert response.status_code == 404
    with sessions() as db:
        assert db.scalar(select(Job)) is None


def test_scan_sets_repository_and_duplicates_conflict(client: TestClient) -> None:
    payload = {"provider": "local", "owner": "o", "name": "n"}
    created = client.post("/v1/repositories", json=payload, headers=AUTH).json()

    job = client.post(f"/v1/repositories/{created['id']}/scan", headers=AUTH).json()
    duplicate = client.post("/v1/repositories", json=payload, headers=AUTH)

    assert job["repository_id"] == created["id"]
    assert duplicate.status_code == 409
    assert len(client.get("/v1/repositories", headers=AUTH).json()["items"]) == 1


# R17


def _ignore_regex(pattern: str) -> re.Pattern[str]:
    regex = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*")
    return re.compile(regex.replace(r"\[cod\]", "[cod]"))


def _docker_ignored(path: str) -> bool:
    """Evaluate the subset of .dockerignore syntax this repository uses."""
    parts = path.split("/")
    prefixes = ["/".join(parts[: index + 1]) for index in range(len(parts))]
    ignored = False
    for line in (ROOT / ".dockerignore").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        regex = _ignore_regex(line.removeprefix("!"))
        if any(regex.fullmatch(prefix) for prefix in prefixes):
            ignored = not negated
    return ignored


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.production",
        "api/.env",
        ".git/config",
        ".venv/bin/python",
        "ai-design/notes.md",
        ".serena/project.yml",
        ".agents/x",
        ".codex/x",
        "api/app/__pycache__/main.pyc",
        "watchtower.egg-info/PKG-INFO",
        "frontend/node_modules/x/index.js",
        "dist/package.whl",
    ],
)
def test_build_context_excludes_secrets_and_local_files(path: str) -> None:
    assert _docker_ignored(path)


def test_build_context_keeps_every_dockerfile_copy_source() -> None:
    sources = {".env.example"}
    for dockerfile in ROOT.glob("*/Dockerfile"):
        for line in dockerfile.read_text().splitlines():
            if line.startswith("COPY "):
                sources.update(line.split()[1:-1])
    skipped = {"__pycache__", "node_modules"}
    for source in sources:
        top = ROOT / source
        assert top.exists(), source
        for file in [top, *top.rglob("*")]:
            relative = file.relative_to(ROOT)
            if file.is_file() and not skipped & set(relative.parts) and file.suffix != ".pyc":
                assert not _docker_ignored(relative.as_posix()), relative
