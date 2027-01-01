"""Concurrency behaviour that SQLite cannot exercise. Set TEST_POSTGRES_URL to run.

Everything happens in a throwaway schema that is dropped afterwards.
"""

import base64
import hashlib
import json
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from api.app.config import Settings, get_settings
from api.app.database import Base, get_db
from api.app.main import app
from api.app.models import (
    AdvisoryFix,
    Host,
    HostExposure,
    HostTask,
    KevEntry,
    Notification,
    PatchPolicy,
    now_utc,
)
from api.app.services import fleet

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL is not set")

ADMIN = {"Authorization": "Bearer admin-secret"}
THREADS = 8
SETTINGS = Settings(
    _env_file=None,
    api_tokens="a:admin-secret:admin",
    fleet_actions_enabled=True,
    slack_webhook_url=None,
    discord_webhook_url=None,
)


@pytest.fixture
def sessions():
    schema = f"fleet_test_{uuid.uuid4().hex}"
    admin = create_engine(URL)
    with admin.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_engine(
        URL, connect_args={"options": f"-csearch_path={schema}"}, pool_size=THREADS * 2
    )
    try:
        Base.metadata.create_all(engine)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

        def override_db():
            with factory() as db:
                yield db

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_settings] = lambda: SETTINGS
        yield factory
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        admin.dispose()


def concurrently(function, count=THREADS):
    barrier = threading.Barrier(count)

    def run(index):
        barrier.wait(timeout=10)
        return function(index)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(run, range(count)))


def token(client):
    return client.post(
        "/v1/hosts/enrollment-tokens",
        json={"label": "t", "host_group": "web"},
        headers=ADMIN,
    ).json()["token"]


def enroll(client, value, machine_id):
    return client.post(
        "/v1/agent/enroll",
        json={"token": value, "machine_id": machine_id, "hostname": machine_id, "facts": {}},
    )


def enrolled(client, machine_id="m"):
    data = enroll(client, token(client), machine_id).json()
    return data["host_id"], {"Authorization": f"Bearer {data['credential']}"}


@pytest.mark.parametrize("attempt", range(3))
def test_token_cannot_be_used_twice(sessions, attempt):
    with TestClient(app) as client:
        value = token(client)
        codes = concurrently(lambda i: enroll(client, value, f"m{i}").status_code)
    assert sorted(codes) == [201] + [401] * (THREADS - 1)
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(Host)) == 1


@pytest.mark.parametrize("attempt", range(3))
def test_same_machine_with_different_tokens_enrolls_once(sessions, attempt):
    with TestClient(app) as client:
        values = [token(client) for _ in range(THREADS)]
        codes = concurrently(lambda i: enroll(client, values[i], "same").status_code)
    assert sorted(codes) == [201] + [409] * (THREADS - 1)
    with sessions() as db:
        assert db.scalar(text("SELECT count(*) FROM host_enrollment_tokens WHERE used_at IS NULL"))
        assert db.scalar(select(func.count()).select_from(Host)) == 1


@pytest.mark.parametrize("attempt", range(3))
def test_simultaneous_checkins_dispatch_one_task(sessions, attempt):
    with TestClient(app) as client:
        host_id, agent = enrolled(client)
        task_id = client.post(
            f"/v1/hosts/{host_id}/tasks", json={"task_type": "reboot"}, headers=ADMIN
        ).json()["id"]
        responses = concurrently(
            lambda _: client.post("/v1/agent/checkin", json={"facts": {}}, headers=agent)
        )
    assert {r.status_code for r in responses} == {200}
    assert {r.json()["task"]["id"] for r in responses} == {task_id}
    with sessions() as db:
        dispatches = db.scalar(
            text("SELECT count(*) FROM audit_logs WHERE action = 'host_task.dispatch'")
        )
    assert dispatches == 1


def test_simultaneous_manual_creates_yield_one_task(sessions):
    with TestClient(app) as client:
        host_id, _ = enrolled(client)
        codes = concurrently(
            lambda _: (
                client.post(
                    f"/v1/hosts/{host_id}/tasks", json={"task_type": "reboot"}, headers=ADMIN
                ).status_code
            )
        )
    assert sorted(codes) == [201] + [409] * (THREADS - 1)


def test_active_task_index_is_partial(sessions):
    with TestClient(app) as client:
        host_id, _ = enrolled(client)
    values = {"host_id": uuid.UUID(host_id), "task_type": "reboot", "created_by": "x"}
    with sessions() as db:
        for status in ("succeeded", "failed", "queued"):
            db.add(HostTask(status=status, expires_at=now_utc(), **values))
        db.commit()
        db.add(HostTask(status="dispatched", expires_at=now_utc(), **values))
        with pytest.raises(IntegrityError):
            db.commit()


@pytest.mark.parametrize("attempt", range(5))
def test_result_and_timeout_cannot_both_win(sessions, attempt):
    with TestClient(app) as client:
        host_id, agent = enrolled(client)
        task_id = client.post(
            f"/v1/hosts/{host_id}/tasks", json={"task_type": "reboot"}, headers=ADMIN
        ).json()["id"]
        client.post("/v1/agent/checkin", json={"facts": {}}, headers=agent)

        def race(index):
            if index:
                with sessions() as db:
                    fleet.run_tick(db, now_utc() + timedelta(hours=4), SETTINGS)
                return None
            return client.post(
                f"/v1/agent/tasks/{task_id}/result",
                json={"status": "succeeded"},
                headers=agent,
            ).status_code

        code = concurrently(race, 2)[0]
    with sessions() as db:
        task = db.get(HostTask, uuid.UUID(task_id))
    assert (code, task.status) in ((200, "succeeded"), (409, "failed"))


@pytest.mark.parametrize("attempt", range(3))
def test_concurrent_planners_respect_max_concurrent(sessions, attempt):
    with TestClient(app) as client:
        agents = [enrolled(client, f"m{i}")[1] for i in range(6)]
        for agent in agents:
            client.post(
                "/v1/agent/checkin",
                json={"facts": {}, "inventory": {"updates": [{"name": "p", "security": True}]}},
                headers=agent,
            )
        policy_id = client.post(
            "/v1/patch-policies",
            json={"name": "web", "host_group": "web", "enabled": True, "max_concurrent": 2},
            headers=ADMIN,
        ).json()["id"]
        client.post(f"/v1/patch-policies/{policy_id}/run-now", headers=ADMIN)

        def plan(index):
            if index % 2:
                client.post("/v1/agent/checkin", json={"facts": {}}, headers=agents[index % 6])
                return
            with sessions() as db:
                fleet.run_tick(db, now_utc(), SETTINGS)

        concurrently(plan)
        with sessions() as db:
            fleet.run_tick(db, now_utc(), SETTINGS)
    with sessions() as db:
        active = db.scalar(
            select(func.count())
            .select_from(HostTask)
            .where(HostTask.status.in_(fleet.ACTIVE_TASK_STATUSES))
        )
    assert active == 2


def test_full_tick_runs_cleanly(sessions, caplog):
    """run_tick logs and swallows errors, so prove every query it issues works on PostgreSQL."""
    settings = SETTINGS.model_copy(update={"slack_webhook_url": "https://hooks.example.com/x"})
    with TestClient(app) as client:
        agents = [enrolled(client, f"m{i}") for i in range(3)]
        for _, agent in agents:
            client.post(
                "/v1/agent/checkin",
                json={"facts": {}, "inventory": {"updates": [{"name": "p", "security": True}]}},
                headers=agent,
            )
        policy_id = client.post(
            "/v1/patch-policies",
            json={"name": "web", "host_group": "web", "enabled": True, "max_concurrent": 2},
            headers=ADMIN,
        ).json()["id"]
        client.post(f"/v1/patch-policies/{policy_id}/run-now", headers=ADMIN)
        client.post(
            f"/v1/hosts/{agents[2][0]}/tasks",
            json={"task_type": "reboot", "expires_in_minutes": 5},
            headers=ADMIN,
        )
        with sessions() as db:
            fleet.run_tick(db, now_utc(), settings)
        task = client.post("/v1/agent/checkin", json={"facts": {}}, headers=agents[0][1]).json()
        assert task["task"]["task_type"] == "apply_patches"
        with sessions() as db:
            fleet.run_tick(db, now_utc() + timedelta(hours=4), settings)
        for path in ("/v1/hosts?offline=true", "/v1/hosts/summary", "/v1/host-tasks?limit=1"):
            assert client.get(path, headers=ADMIN).status_code == 200, path
        page = client.get("/v1/host-tasks?limit=1", headers=ADMIN).json()
        following = client.get(
            "/v1/host-tasks", params={"limit": 1, "cursor": page["next_cursor"]}, headers=ADMIN
        )
        assert following.status_code == 200 and following.json()["items"]
        policies = client.get("/v1/patch-policies", headers=ADMIN).json()["items"]
        assert policies[0]["halted_at"] is not None
        # A day later the hosts still answer but have sent no inventory since.
        later = now_utc() + timedelta(hours=25)
        with sessions() as db:
            for host in db.scalars(select(Host)):
                host.last_seen_at = later
            db.commit()
            fleet.run_tick(db, later, settings)
    assert [record for record in caplog.records if record.name == "watchtower.fleet"] == []
    with sessions() as db:
        kinds = set(
            db.scalars(text("SELECT metadata_json->>'notification_kind' FROM notifications"))
        )
        statuses = sorted(db.scalars(select(HostTask.status)))
    assert kinds == {
        "fleet_task_failed",
        "fleet_host_offline",
        "fleet_policy_halted",
        "fleet_inventory_stale",
    }
    assert statuses == ["expired", "failed"]


@pytest.mark.parametrize("attempt", range(3))
def test_simultaneous_checkins_expire_a_stale_dispatched_task_once(sessions, attempt):
    with TestClient(app) as client:
        host_id, agent = enrolled(client)
        client.post(f"/v1/hosts/{host_id}/tasks", json={"task_type": "reboot"}, headers=ADMIN)
        client.post("/v1/agent/checkin", json={"facts": {}}, headers=agent)
        with sessions() as db:
            db.scalars(select(HostTask)).one().expires_at = now_utc() - timedelta(seconds=1)
            db.commit()
        responses = concurrently(
            lambda _: client.post("/v1/agent/checkin", json={"facts": {}}, headers=agent)
        )
    assert [(r.status_code, r.json()["task"]) for r in responses] == [(200, None)] * THREADS
    with sessions() as db:
        assert db.scalars(select(HostTask.status)).all() == ["expired"]
        expiries = db.scalar(
            text("SELECT count(*) FROM audit_logs WHERE action = 'host_task.expire'")
        )
    assert expiries == 1


@pytest.mark.parametrize("attempt", range(3))
def test_simultaneous_ticks_alert_and_open_urgent_once(sessions, attempt):
    now = now_utc()
    settings = Settings(
        _env_file=None,
        fleet_actions_enabled=True,
        slack_webhook_url="https://hooks.example.com/x",
        discord_webhook_url=None,
    )
    with sessions() as db:
        db.add(
            KevEntry(
                cve="CVE-2026-1000",
                vendor="v",
                product="p",
                name="n",
                date_added=now.date(),
            )
        )
        db.add(
            AdvisoryFix(
                cve="CVE-2026-1000",
                platform="Debian:12",
                package="openssl",
                fixed_version="1.0-2",
            )
        )
        update = {"name": "openssl", "current": "1.0-1", "candidate": "1.0-2", "security": True}
        for name in ("a", "b"):
            db.add(
                Host(
                    machine_id=name,
                    hostname=name,
                    host_group="web",
                    credential_hash=fleet.hash_secret(name),
                    os_id="debian",
                    os_version="12",
                    inventory={"updates": [update]},
                    inventory_at=now,
                    last_seen_at=now,
                    security_updates=1,
                )
            )
        # No window of its own: only the urgent one can hand out work.
        db.add(
            PatchPolicy(
                name="web",
                host_group="web",
                enabled=True,
                kev_action="apply",
                window_days=[],
                max_concurrent=2,
            )
        )
        db.commit()

    def tick(_):
        with sessions() as db:
            fleet.run_tick(db, now_utc(), settings)

    concurrently(tick)
    tick(0)
    with sessions() as db:
        kinds = [n.metadata_json["notification_kind"] for n in db.scalars(select(Notification))]
        assert sorted(kinds) == ["fleet_kev_exposure"] * 2 + ["fleet_policy_urgent"]
        assert db.scalar(select(func.count()).select_from(HostExposure)) == 2
        assert db.scalar(select(func.count()).select_from(HostTask)) == 2


def test_concurrent_grant_uploads_and_one_expiry_alert(sessions, caplog):
    settings = SETTINGS.model_copy(update={"slack_webhook_url": "https://hooks.example.com/x"})
    now = int(now_utc().timestamp())
    grants = {"type": "watchtower-grant", "groups": ["web", "db"], "rules": []}
    grants.update(issued_at=now, expires_at=now + 86400)
    document = {
        "payload": base64.b64encode(json.dumps(grants).encode()).decode(),
        "signature": "AAAA",
    }
    with TestClient(app) as client:
        _, agent = enrolled(client)
        client.post("/v1/agent/checkin", json={"facts": {"grant_group": "web"}}, headers=agent)

        def upload(_):
            return client.post("/v1/operator-grants", json=document, headers=ADMIN).status_code

        assert sorted(concurrently(upload)) == [201] + [409] * (THREADS - 1)

    def tick(_):
        with sessions() as db:
            fleet.run_tick(db, now_utc(), settings)

    concurrently(tick)
    tick(0)
    assert "fleet step failed" not in caplog.text
    with sessions() as db:
        kinds = [n.metadata_json["notification_kind"] for n in db.scalars(select(Notification))]
    assert kinds == ["fleet_grant_expiry"]


def test_concurrent_release_uploads_and_one_update_task(sessions, caplog):
    content = b"\x00\xff" * 1000
    release = {"type": "watchtower-agent-release", "version": "0.10.0", "issued_at": 0}
    release.update(size=len(content), sha256=hashlib.sha256(content).hexdigest())
    document = {
        "payload": base64.b64encode(json.dumps(release).encode()).decode(),
        "signature": "AAAA",
        "content": base64.b64encode(content).decode(),
    }
    facts = {"facts": {"agent_version": "0.9.0", "self_update": True}}
    with TestClient(app) as client:
        _, agent = enrolled(client)

        def upload(_):
            return client.post("/v1/agent-releases", json=document, headers=ADMIN).status_code

        assert sorted(concurrently(upload)) == [201] + [409] * (THREADS - 1)
        client.post("/v1/agent/checkin", json={**facts, "inventory": {}}, headers=agent)
        policy = {"name": "web", "host_group": "web", "enabled": True, "update_agent": True}
        assert client.post("/v1/patch-policies", json=policy, headers=ADMIN).status_code == 201
        window = {"duration_minutes": 60}
        [row] = client.get("/v1/patch-policies", headers=ADMIN).json()["items"]
        url = f"/v1/patch-policies/{row['id']}/run-now"
        assert client.post(url, json=window, headers=ADMIN).status_code == 200

        def tick(_):
            with sessions() as db:
                fleet.run_tick(db, now_utc(), SETTINGS)

        concurrently(tick)
        tick(0)
        assert "fleet planning failed" not in caplog.text
        given = client.post("/v1/agent/checkin", json=facts, headers=agent).json()["task"]
        assert given["task_type"] == "update_agent" and given["release"]["signature"] == "AAAA"
        answer = client.post("/v1/agent/release", json={"version": "0.10.0"}, headers=agent)
        assert base64.b64decode(answer.json()["content"]) == content
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(HostTask)) == 1
