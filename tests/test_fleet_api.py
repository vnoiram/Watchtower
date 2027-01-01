import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.app.config import Settings, get_settings
from api.app.database import Base, get_db
from api.app.main import app
from api.app.models import (
    AuditLog,
    Host,
    HostEnrollmentToken,
    HostTask,
    Notification,
    PatchPolicy,
    now_utc,
)
from api.app.services import fleet

ADMIN = {"Authorization": "Bearer admin-secret"}
OPERATOR = {"Authorization": "Bearer operator-secret"}
VIEWER = {"Authorization": "Bearer viewer-secret"}
FACTS = {"os_id": "debian", "boot_id": "boot-1", "hostname": "web-1", "reboot_required": False}
UPDATES = [
    {"name": "openssl", "current": "1", "candidate": "2", "security": True},
    {"name": "vim", "current": "1", "candidate": "2", "security": False},
]


def make_settings(**overrides):
    values = {
        "api_tokens": "a:admin-secret:admin,o:operator-secret:operator,v:viewer-secret:viewer",
        "fleet_actions_enabled": True,
        "slack_webhook_url": "https://hooks.example.com/x",
    }
    return Settings(_env_file=None, **{**values, **overrides})


class Env:
    def __init__(self):
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        Base.metadata.create_all(engine)
        self.engine = engine
        self.sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        self.settings = make_settings()
        self.client = TestClient(app)

    def db(self):
        with self.sessions() as session:
            yield session

    def all(self, model):
        with self.sessions() as session:
            return list(session.scalars(select(model)))

    def token(self, **overrides):
        body = {"label": "t", "host_group": "web", "ring": 0, **overrides}
        response = self.client.post("/v1/hosts/enrollment-tokens", json=body, headers=ADMIN)
        assert response.status_code == 201, response.text
        return response.json()["token"]

    def enroll(self, machine_id="machine-1", token=None, **overrides):
        body = {
            "token": token or self.token(),
            "machine_id": machine_id,
            "hostname": "web-1",
            "facts": FACTS,
            **overrides,
        }
        return self.client.post("/v1/agent/enroll", json=body)

    def agent(self, machine_id="machine-1"):
        data = self.enroll(machine_id).json()
        return data["host_id"], {"Authorization": f"Bearer {data['credential']}"}

    def checkin(self, auth, **body):
        return self.client.post("/v1/agent/checkin", json={"facts": FACTS, **body}, headers=auth)

    def result(self, auth, task_id, status="succeeded", **body):
        return self.client.post(
            f"/v1/agent/tasks/{task_id}/result",
            json={"status": status, "result": {}, **body},
            headers=auth,
        )

    def task(self, host_id, task_type="apply_patches", **body):
        return self.client.post(
            f"/v1/hosts/{host_id}/tasks",
            json={"task_type": task_type, **body},
            headers=ADMIN,
        )

    def policy(self, **overrides):
        body = {"name": "web", "host_group": "web", "enabled": True, **overrides}
        return self.client.post("/v1/patch-policies", json=body, headers=ADMIN)


@pytest.fixture
def env():
    environment = Env()
    app.dependency_overrides[get_db] = environment.db
    app.dependency_overrides[get_settings] = lambda: environment.settings
    yield environment
    app.dependency_overrides.clear()
    environment.engine.dispose()


def test_enrollment_stores_only_hashes_and_audits(env):
    token = env.token()
    response = env.enroll(token=token)
    assert response.status_code == 201
    credential = response.json()["credential"]
    assert credential.startswith("wta_") and len(credential) > 40
    (host,) = env.all(Host)
    (row,) = env.all(HostEnrollmentToken)
    assert host.credential_hash == fleet.hash_secret(credential)
    assert row.token_hash == fleet.hash_secret(token) and row.host_id == host.id
    logs = env.all(AuditLog)
    assert {log.actor for log in logs} == {"a", "agent-enrollment"}
    stored = json.dumps([log.metadata_json for log in logs])
    assert token not in stored and credential not in stored


def test_enrollment_token_single_use_expired_and_unknown(env):
    token = env.token()
    assert env.enroll("m1", token=token).status_code == 201
    reused = env.enroll("m2", token=token)
    unknown = env.enroll("m2", token="nope")
    expired = env.token()
    with env.sessions() as db:
        row = db.scalar(
            select(HostEnrollmentToken).where(
                HostEnrollmentToken.token_hash == fleet.hash_secret(expired)
            )
        )
        row.expires_at = now_utc() - timedelta(seconds=1)
        db.commit()
    late = env.enroll("m2", token=expired)
    assert reused.status_code == unknown.status_code == late.status_code == 401
    assert reused.json() == unknown.json() == late.json()
    assert len(env.all(Host)) == 1


def test_reenrollment_requires_revoke_and_rotates_credential(env):
    host_id, old = env.agent()
    token = env.token(host_group="db", ring=2)
    assert env.enroll(token=token).status_code == 409
    # The refused attempt must not consume the token.
    assert env.client.post(f"/v1/hosts/{host_id}/revoke", headers=ADMIN).status_code == 200
    assert env.checkin(old).status_code == 401
    again = env.enroll(token=token)
    assert again.status_code == 201 and again.json()["host_id"] == host_id
    (host,) = env.all(Host)
    assert (host.host_group, host.ring, host.status) == ("db", 2, "active")
    assert env.checkin(old).status_code == 401
    new = {"Authorization": f"Bearer {again.json()['credential']}"}
    assert env.checkin(new).status_code == 200


def test_management_and_agent_credentials_are_not_interchangeable(env):
    _, agent = env.agent()
    assert env.client.get("/v1/hosts", headers=agent).status_code == 401
    assert env.client.get("/v1/jobs", headers=agent).status_code == 401
    assert env.checkin(ADMIN).status_code == 401
    assert env.checkin({"Authorization": "Bearer wta_unknown"}).status_code == 401
    assert env.checkin({}).status_code == 401


def test_checkin_counts_updates_server_side_and_tracks_facts(env):
    _, agent = env.agent()
    assert env.checkin(agent).json() == {"task": None, "inventory_requested": True}
    facts = {**FACTS, "hostname": "renamed", "reboot_required": True, "new_field": 1}
    response = env.client.post(
        "/v1/agent/checkin",
        json={
            "facts": facts,
            "inventory": {"updates": UPDATES, "extra": True},
            "pending_updates": 999,
            "machine_id": "other",
        },
        headers=agent,
    )
    assert response.status_code == 200 and response.json()["inventory_requested"] is False
    (host,) = env.all(Host)
    assert (host.pending_updates, host.security_updates) == (2, 1)
    assert (host.hostname, host.machine_id, host.reboot_required) == ("renamed", "machine-1", True)
    assert env.checkin(agent).json()["inventory_requested"] is False


def test_nul_and_unstorable_values_are_stripped(env):
    host_id, agent = env.agent()
    env.task(host_id)
    # Sent as raw JSON: the client refuses to encode a lone surrogate itself.
    raw = '{"facts": {}, "inventory": {"stale_services": ["a\\u0000b\\ud800"]}}'
    agent_json = {**agent, "Content-Type": "application/json"}
    response = env.client.post("/v1/agent/checkin", content=raw, headers=agent_json)
    assert response.status_code == 200, response.text
    task_id = response.json()["task"]["id"]
    body = '{"status": "failed", "error": "x\\u0000y", "result": {"k\\u0000": ["v\\u0000", NaN]}}'
    response = env.client.post(
        f"/v1/agent/tasks/{task_id}/result", content=body, headers=agent_json
    )
    assert response.status_code == 200, response.text
    (task,) = env.all(HostTask)
    assert (task.error, task.result) == ("xy", {"k": ["v", None]})
    assert env.all(Host)[0].inventory["stale_services"] == ["ab?"]


def test_payload_limits(env):
    host_id, agent = env.agent()
    env.task(host_id)
    task_id = env.checkin(agent).json()["task"]["id"]
    update = {"name": "p"}
    assert env.checkin(agent, inventory={"updates": [update] * 5001}).status_code == 422
    assert env.checkin(agent, inventory={"stale_services": ["u"] * 501}).status_code == 422
    assert env.checkin(agent, inventory={"updates": [{"name": "x" * 257}]}).status_code == 422
    big = env.result(agent, task_id, result={"output": "x" * (256 * 1024)})
    assert big.status_code == 422
    assert env.result(agent, task_id, status="cancelled").status_code == 422
    assert env.result(agent, task_id, status="failed", error="e" * 20000).status_code == 200
    assert len(env.all(HostTask)[0].error) == 8192


def test_body_limit_middleware(env):
    _, agent = env.agent()
    huge = b" " * (1024 * 1024 + 1)
    too_large = env.client.post("/v1/agent/enroll", content=huge)
    assert too_large.status_code == 413
    assert too_large.json() == {
        "type": "about:blank",
        "title": "Content Too Large",
        "status": 413,
        "detail": "Request body exceeds 1 MiB",
        "instance": None,
    }

    def chunks():
        yield b"{}"

    for path in ("/v1/agent/enroll", "/v1/agent/checkin", "//v1/agent/../agent/enroll"):
        response = env.client.post(path, content=chunks(), headers=agent)
        assert response.status_code in (404, 411), (path, response.status_code)
    assert env.client.post("/v1/agent/enroll", content=chunks()).status_code == 411
    # Other routes are unaffected.
    assert env.client.get("/healthz").status_code == 200


def _call_middleware(scope_headers, messages, path="/v1/agent/enroll", root_path=""):
    import asyncio

    from api.app.routers.agent import AgentBodyLimitMiddleware

    seen, sent = [], []

    async def inner(scope, receive, send):
        seen.append(await receive())

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "root_path": root_path,
        "headers": scope_headers,
    }
    asyncio.run(AgentBodyLimitMiddleware(inner)(scope, receive, send))
    return seen, [message.get("status") for message in sent if "status" in message]


def test_body_limit_ignores_a_lying_content_length():
    part = {"type": "http.request", "body": b"x" * 600_000, "more_body": True}
    seen, statuses = _call_middleware([(b"content-length", b"5")], [part, dict(part)])
    assert (seen, statuses) == ([], [413])


def test_body_limit_chunked_with_content_length_and_root_path():
    headers = [(b"content-length", b"2"), (b"transfer-encoding", b"chunked")]
    assert _call_middleware(headers, [])[1] == [411]
    assert _call_middleware([], [], path="/prefix/v1/agent/enroll", root_path="/prefix")[1] == [411]


def test_task_flow_redelivery_and_idempotent_result(env):
    host_id, agent = env.agent()
    created = env.task(host_id, parameters={"reboot": "if_required"}, expires_in_minutes=30)
    assert created.status_code == 201
    assert env.task(host_id, "reboot").status_code == 409
    first = env.checkin(agent).json()["task"]
    assert first["task_type"] == "apply_patches"
    assert first["parameters"] == {
        "scope": "security",
        "restart_services": True,
        "reboot": "if_required",
    }
    assert 1700 < first["reboot_within_seconds"] <= 1800
    assert env.checkin(agent).json()["task"]["id"] == first["id"]
    assert env.result(agent, first["id"]).json() == {"status": "succeeded"}
    assert env.result(agent, first["id"]).status_code == 200
    assert env.result(agent, first["id"], status="failed").status_code == 409
    assert env.checkin(agent).json()["task"] is None


def test_result_of_another_host_is_not_found(env):
    host_id, _ = env.agent("m1")
    _, other = env.agent("m2")
    task_id = env.task(host_id).json()["id"]
    assert env.result(other, task_id).status_code == 404
    assert env.result(other, "00000000-0000-0000-0000-000000000000").status_code == 404


def test_result_for_queued_or_timed_out_task_conflicts(env):
    host_id, agent = env.agent()
    task_id = env.task(host_id).json()["id"]
    assert env.result(agent, task_id).status_code == 409
    env.checkin(agent)
    with env.sessions() as db:
        timeout = timedelta(minutes=env.settings.fleet_task_timeout_minutes + 1)
        fleet.run_tick(db, now_utc() + timeout, env.settings)
    assert env.result(agent, task_id).status_code == 409
    assert env.result(agent, task_id, status="failed").status_code == 200
    assert env.all(HostTask)[0].error == "no result"


def test_failed_result_notifies(env):
    host_id, agent = env.agent()
    task_id = env.task(host_id).json()["id"]
    env.checkin(agent)
    env.result(agent, task_id, status="failed", error="apt failed")
    env.result(agent, task_id, status="failed", error="apt failed")
    (notification,) = env.all(Notification)
    assert notification.metadata_json["notification_kind"] == "fleet_task_failed"


def test_kill_switch_withholds_tasks(env):
    host_id, agent = env.agent()
    env.task(host_id)
    env.checkin(agent)
    env.settings = make_settings(fleet_actions_enabled=False)
    assert env.checkin(agent).json()["task"] is None


def test_expired_queued_task_is_not_dispatched(env):
    host_id, agent = env.agent()
    env.task(host_id)
    with env.sessions() as db:
        db.scalars(select(HostTask)).one().expires_at = now_utc() - timedelta(seconds=1)
        db.commit()
    assert env.checkin(agent).json()["task"] is None


def test_cancel_and_revoke(env):
    host_id, agent = env.agent()
    task_id = env.task(host_id).json()["id"]
    cancel = env.client.post(f"/v1/host-tasks/{task_id}/cancel", headers=ADMIN)
    assert cancel.json()["status"] == "cancelled"
    again = env.client.post(f"/v1/host-tasks/{task_id}/cancel", headers=ADMIN)
    assert again.status_code == 409
    second = env.task(host_id).json()["id"]
    env.checkin(agent)
    assert env.client.post(f"/v1/host-tasks/{second}/cancel", headers=ADMIN).status_code == 409
    env.client.post(f"/v1/hosts/{host_id}/revoke", headers=ADMIN)
    assert {task.status for task in env.all(HostTask)} == {"cancelled"}
    assert env.task(host_id).status_code == 409
    assert env.result(agent, second).status_code == 401


@pytest.mark.parametrize(
    "body",
    [
        {"task_type": "shell"},
        {"task_type": "reboot", "parameters": {"unit": "sshd"}},
        {"task_type": "restart_services", "parameters": {"units": ["sshd"]}},
        {"task_type": "apply_patches", "parameters": {"scope": "everything"}},
        {"task_type": "apply_patches", "parameters": {"restart_services": "yes"}},
        {"task_type": "apply_patches", "command": "id"},
        {"task_type": "reboot", "expires_in_minutes": 4},
        {"task_type": "reboot", "expires_in_minutes": 1441},
    ],
)
def test_task_input_is_closed(env, body):
    host_id, _ = env.agent()
    response = env.client.post(f"/v1/hosts/{host_id}/tasks", json=body, headers=ADMIN)
    assert response.status_code == 422


MUTATIONS = [
    ("post", "/v1/hosts/enrollment-tokens", {"label": "x", "host_group": "web"}),
    ("patch", "/v1/hosts/{id}", {"ring": 1}),
    ("post", "/v1/hosts/{id}/revoke", None),
    ("post", "/v1/hosts/{id}/tasks", {"task_type": "reboot"}),
    ("post", "/v1/host-tasks/{id}/cancel", None),
    ("post", "/v1/patch-policies", {"name": "n", "host_group": "g"}),
    ("patch", "/v1/patch-policies/{id}", {"enabled": False}),
    ("post", "/v1/patch-policies/{id}/resume", None),
    ("post", "/v1/patch-policies/{id}/run-now", None),
]
ZERO = "00000000-0000-0000-0000-000000000000"


@pytest.mark.parametrize("method,path,body", MUTATIONS)
def test_mutations_need_admin_and_a_non_default_token(env, method, path, body):
    call = getattr(env.client, method)
    kwargs = {"json": body} if body is not None else {}
    url = path.format(id=ZERO)
    assert call(url, headers=VIEWER, **kwargs).status_code == 403
    assert call(url, headers=OPERATOR, **kwargs).status_code == 403
    env.settings = make_settings(api_tokens="", api_token="change-me")
    default = {"Authorization": "Bearer change-me"}
    assert call(url, headers=default, **kwargs).status_code == 503
    assert call(url, **kwargs).status_code == 401
    env.settings = make_settings(api_tokens="", api_token="a-real-token")
    response = call(url, headers={"Authorization": "Bearer a-real-token"}, **kwargs)
    assert response.status_code not in (401, 403, 503)


def test_viewer_reads(env):
    host_id, agent = env.agent()
    env.checkin(agent, inventory={"updates": UPDATES})
    env.task(host_id)
    env.policy()
    for path in (
        "/v1/hosts",
        "/v1/hosts/summary",
        f"/v1/hosts/{host_id}",
        "/v1/host-tasks",
        "/v1/patch-policies",
    ):
        response = env.client.get(path, headers=VIEWER)
        assert response.status_code == 200, path
        assert "credential" not in response.text
    summary = env.client.get("/v1/hosts/summary", headers=VIEWER).json()
    assert (summary["total"], summary["with_security_updates"], summary["active_tasks"]) == (
        1,
        1,
        1,
    )
    detail = env.client.get(f"/v1/hosts/{host_id}", headers=VIEWER).json()
    assert detail["inventory"]["updates"][0]["name"] == "openssl"
    assert detail["last_seen_at"].endswith("Z")


def test_host_filters_and_pagination(env):
    for index in range(3):
        env.agent(f"m{index}")
    with env.sessions() as db:
        host = db.scalar(select(Host).where(Host.machine_id == "m0"))
        host.last_seen_at = now_utc() - timedelta(hours=1)
        db.commit()

    def machines(**params):
        response = env.client.get("/v1/hosts", params=params, headers=VIEWER)
        return [item["machine_id"] for item in response.json()["items"]], response.json()

    assert machines(offline=True)[0] == ["m0"]
    assert machines(offline=False)[0] == ["m1", "m2"]
    assert machines(group="nope")[0] == []
    assert machines(status="revoked")[0] == []
    first, page = machines(limit=2)
    second, last = machines(limit=2, cursor=page["next_cursor"])
    assert first + second == ["m0", "m1", "m2"] and last["next_cursor"] is None
    assert env.client.get("/v1/hosts?cursor=@@", headers=VIEWER).status_code == 400


def test_task_listing_is_newest_first_with_cursor(env):
    host_id, _ = env.agent()
    ids = []
    for _ in range(3):
        ids.append(env.task(host_id).json()["id"])
        env.client.post(f"/v1/host-tasks/{ids[-1]}/cancel", headers=ADMIN)
    first = env.client.get("/v1/host-tasks?limit=2", headers=VIEWER).json()
    second = env.client.get(
        "/v1/host-tasks", params={"limit": 2, "cursor": first["next_cursor"]}, headers=VIEWER
    ).json()
    assert [item["id"] for item in first["items"] + second["items"]] == ids[::-1]
    assert first["items"][0]["hostname"] == "web-1"
    assert env.client.get("/v1/host-tasks?cursor=@@", headers=VIEWER).status_code == 400


def test_policy_defaults_are_safe_and_validated(env):
    created = env.client.post(
        "/v1/patch-policies", json={"name": "n", "host_group": "g"}, headers=ADMIN
    ).json()
    assert (created["enabled"], created["reboot"], created["scope"]) == (False, "never", "security")
    assert (created["max_concurrent"], created["max_failures"]) == (1, 1)
    assert env.policy(name="n").status_code == 409
    assert env.policy(host_group="g").status_code == 409
    for bad in (
        {"soak_minutes": 30, "window_duration_minutes": 30},
        {"window_days": [7]},
        {"window_start_minute": 1440},
        {"max_concurrent": 0},
        {"unknown": 1},
    ):
        assert env.policy(**bad).status_code == 422, bad
    url = f"/v1/patch-policies/{created['id']}"
    for bad in (
        {"enabled": None},
        {"soak_minutes": 180},
        {"window_duration_minutes": 30},
        {"halted_at": "2026-01-01T00:00:00Z"},
    ):
        assert env.client.patch(url, json=bad, headers=ADMIN).status_code == 422, bad
    host_id, _ = env.agent()
    patched = env.client.patch(f"/v1/hosts/{host_id}", json={"ring": None}, headers=ADMIN)
    assert patched.status_code == 422


def test_run_now_resume_and_disable(env):
    policy_id = env.policy().json()["id"]
    url = f"/v1/patch-policies/{policy_id}"
    assert env.client.post(f"{url}/resume", headers=ADMIN).status_code == 409
    assert env.client.post(f"{url}/run-now", headers=ADMIN).status_code == 200
    short = env.client.post(f"{url}/run-now", json={"duration_minutes": 30}, headers=ADMIN)
    assert short.status_code == 409
    with env.sessions() as db:
        db.scalars(select(PatchPolicy)).one().halted_at = now_utc()
        db.commit()
    assert env.client.post(f"{url}/run-now", headers=ADMIN).status_code == 409
    resumed = env.client.post(f"{url}/resume", headers=ADMIN).json()
    assert resumed["halted_at"] is None and resumed["resumed_at"]
    disabled = env.client.patch(url, json={"enabled": False}, headers=ADMIN).json()
    assert disabled["override_until"] is None
    assert env.client.post(f"{url}/run-now", headers=ADMIN).status_code == 409


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"enabled": False}, "policy disabled"),
        ({"host_group": "other"}, "policy group changed"),
    ],
)
def test_policy_changes_cancel_queued_tasks(env, change, reason):
    policy_id = env.policy().json()["id"]
    _, agent = env.agent()
    env.checkin(agent, inventory={"updates": UPDATES})
    env.client.post(f"/v1/patch-policies/{policy_id}/run-now", headers=ADMIN)
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    env.client.patch(f"/v1/patch-policies/{policy_id}", json=change, headers=ADMIN)
    (task,) = env.all(HostTask)
    assert (task.status, task.error) == ("cancelled", reason)


def test_moving_a_host_cancels_its_queued_policy_task(env):
    policy_id = env.policy().json()["id"]
    host_id, agent = env.agent()
    env.checkin(agent, inventory={"updates": UPDATES})
    env.client.post(f"/v1/patch-policies/{policy_id}/run-now", headers=ADMIN)
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    env.client.patch(f"/v1/hosts/{host_id}", json={"host_group": "db"}, headers=ADMIN)
    assert env.all(HostTask)[0].status == "cancelled"
    assert env.checkin(agent).json()["task"] is None


def test_every_mutation_is_audited(env):
    policy_id = env.policy().json()["id"]
    url = f"/v1/patch-policies/{policy_id}"
    env.client.patch(url, json={"soak_minutes": 10}, headers=ADMIN)
    env.client.post(f"{url}/run-now", headers=ADMIN)
    with env.sessions() as db:
        db.scalars(select(PatchPolicy)).one().halted_at = now_utc()
        db.commit()
    env.client.post(f"{url}/resume", headers=ADMIN)
    host_id, agent = env.agent()
    env.client.patch(f"/v1/hosts/{host_id}", json={"ring": 1}, headers=ADMIN)
    task_id = env.task(host_id).json()["id"]
    env.client.post(f"/v1/host-tasks/{task_id}/cancel", headers=ADMIN)
    task_id = env.task(host_id).json()["id"]
    env.checkin(agent)
    env.result(agent, task_id)
    env.client.post(f"/v1/hosts/{host_id}/revoke", headers=ADMIN)
    assert {log.action for log in env.all(AuditLog)} >= {
        "patch_policy.create",
        "patch_policy.update",
        "patch_policy.run_now",
        "patch_policy.resume",
        "host.enrollment_token.create",
        "host.enroll",
        "host.update",
        "host.revoke",
        "host_task.create",
        "host_task.cancel",
        "host_task.dispatch",
        "host_task.result",
    }


def test_existing_consumers_tolerate_fleet_notifications(env):
    host_id, agent = env.agent()
    task_id = env.task(host_id).json()["id"]
    env.checkin(agent)
    env.result(agent, task_id, status="failed", error="boom")
    with env.sessions() as db:
        notification = db.scalars(select(Notification)).one()
        for status in ("sent", "failed"):
            db.add(
                Notification(
                    channel="slack",
                    severity=notification.severity,
                    subject=status,
                    body="b",
                    status=status,
                    sent_at=now_utc() if status == "sent" else None,
                    metadata_json=notification.metadata_json,
                )
            )
        db.commit()
    paths = [
        path
        for path, operations in app.openapi()["paths"].items()
        if "get" in operations and "{" not in path
    ]
    assert len(paths) > 100
    failures = []
    for path in paths:
        response = env.client.get(path, headers=ADMIN)
        if response.status_code >= 500:
            failures.append((path, response.status_code))
    assert failures == []


@pytest.mark.parametrize("depth", [900, 5000])
def test_deeply_nested_body_is_not_a_server_error(env, depth):
    body = '{"facts": ' + "[" * depth + "]" * depth + "}"
    response = env.client.post(
        "/v1/agent/enroll", content=body, headers={"Content-Type": "application/json"}
    )
    # Python 3.11 hits its recursion limit while parsing the deeper body: FastAPI answers 400.
    assert response.status_code in (400, 422)


def test_dispatched_task_past_expiry_is_not_redelivered(env):
    host_id, agent = env.agent()
    env.task(host_id)
    task_id = env.checkin(agent).json()["task"]["id"]
    with env.sessions() as db:
        db.scalars(select(HostTask)).one().expires_at = now_utc() - timedelta(seconds=1)
        db.commit()
    assert env.checkin(agent).json()["task"] is None
    (task,) = env.all(HostTask)
    assert (str(task.id), task.status, task.error) == (task_id, "expired", "not delivered")
    assert "host_task.expire" in {log.action for log in env.all(AuditLog)}
    assert env.all(Notification) == []
    # The host is free for new work again.
    assert env.task(host_id).status_code == 201


def _planned_task(env, **policy):
    policy_id = env.policy(**policy).json()["id"]
    _, agent = env.agent()
    env.checkin(agent, inventory={"updates": UPDATES})
    env.client.post(f"/v1/patch-policies/{policy_id}/run-now", headers=ADMIN)
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    assert [task.status for task in env.all(HostTask)] == ["queued"]
    return policy_id


@pytest.mark.parametrize(
    "change",
    [
        {"reboot": "never"},
        {"scope": "all"},
        {"restart_services": False},
        {"window_start_minute": 60},
        {"window_days": [1]},
        {"max_concurrent": 3},
    ],
)
def test_changed_policy_is_replanned_under_the_new_terms(env, change):
    policy_id = _planned_task(env, reboot="if_required")
    env.client.patch(f"/v1/patch-policies/{policy_id}", json=change, headers=ADMIN)
    (task,) = env.all(HostTask)
    assert (task.status, task.error) == ("cancelled", "policy updated")
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    (replanned,) = [task for task in env.all(HostTask) if task.status == "queued"]
    for key in ("reboot", "scope", "restart_services"):
        if key in change:
            assert replanned.parameters[key] == change[key]


@pytest.mark.parametrize("change", [{"name": "renamed"}, {"reboot": "if_required"}, {}])
def test_rename_or_no_op_update_keeps_queued_tasks(env, change):
    policy_id = _planned_task(env, reboot="if_required")
    env.client.patch(f"/v1/patch-policies/{policy_id}", json=change, headers=ADMIN)
    assert [task.status for task in env.all(HostTask)] == ["queued"]


def test_fleet_notifications_are_not_reported_as_missing_a_finding(env):
    from api.app.routers.notifications import notification_retry_posture_items
    from api.app.routers.quality import metadata_completeness_items, orphan_evidence_items

    with env.sessions() as db:
        for kind in ("fleet_task_failed", "vulnerability_alert"):
            db.add(
                Notification(
                    channel="slack",
                    subject=kind,
                    body="b",
                    status="failed",
                    metadata_json={"notification_kind": kind},
                )
            )
        db.commit()
        ids = {n.subject: str(n.id) for n in db.scalars(select(Notification))}
        fleet_id, other_id = ids["fleet_task_failed"], ids["vulnerability_alert"]
        posture = {
            (str(item["notification_id"]), item["gap_type"])
            for item in notification_retry_posture_items(db)
        }
        completeness = {str(item["resource_id"]) for item in metadata_completeness_items(db)}
        orphans = {str(item["resource_id"]) for item in orphan_evidence_items(db)}
    assert (other_id, "missing_finding_context") in posture
    assert (fleet_id, "missing_finding_context") not in posture
    # The other checks still apply to fleet rows.
    assert (fleet_id, "failed_without_retry_job") in posture
    assert other_id in completeness and fleet_id not in completeness
    assert other_id in orphans and fleet_id not in orphans


def _age_host(env, **values):
    with env.sessions() as db:
        host = db.scalars(select(Host)).one()
        for key, value in values.items():
            setattr(host, key, value)
        db.commit()


def test_inventory_clears_the_stale_alert_and_summary_counts_it(env):
    _, agent = env.agent()
    long_ago = now_utc() - timedelta(hours=25)
    _age_host(env, created_at=long_ago)

    def stale():
        return env.client.get("/v1/hosts/summary", headers=VIEWER).json()["stale_inventory"]

    assert stale() == 1
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    env.checkin(agent)
    assert env.all(Host)[0].inventory_alerted_at is not None
    env.checkin(agent, inventory={"updates": []})
    assert env.all(Host)[0].inventory_alerted_at is None
    assert stale() == 0


def test_reenrollment_restarts_the_inventory_clock(env):
    host_id, _ = env.agent()
    long_ago = now_utc() - timedelta(days=30)
    _age_host(env, created_at=long_ago, inventory_alerted_at=long_ago)
    env.client.post(f"/v1/hosts/{host_id}/revoke", headers=ADMIN)
    env.agent()
    assert env.all(Host)[0].inventory_alerted_at is None
    with env.sessions() as db:
        fleet.run_tick(db, now_utc(), env.settings)
    assert env.all(Notification) == []
