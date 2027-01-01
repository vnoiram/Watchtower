"""The tower side of signed operator grants, and one run of the real agent against it."""

import base64
import json
import os
import shutil
import time
from datetime import timedelta

import pytest

from api.app.config import get_settings
from api.app.database import get_db
from api.app.main import app
from api.app.models import AuditLog, Host, HostTask, Notification, OperatorGrant, now_utc
from api.app.services import fleet
from scripts import operator_sign
from tests.test_agent import Rig
from tests.test_agent_grants import BOTH, RULES, WINDOW, keys, payload  # noqa: F401
from tests.test_fleet_api import ADMIN, FACTS, OPERATOR, VIEWER, Env


# ---------------------------------------------------------------- tower


@pytest.fixture
def env():
    saved = dict(app.dependency_overrides)
    env = Env()
    app.dependency_overrides[get_db] = env.db
    app.dependency_overrides[get_settings] = lambda: env.settings
    yield env
    app.dependency_overrides.clear()
    app.dependency_overrides.update(saved)
    env.engine.dispose()


def unsigned(**changes):
    """The tower does not check signatures."""
    now = int(time.time())
    data = payload(issued_at=now, expires_at=now + 30 * 86400)
    data.update(changes)
    return {
        "payload": base64.b64encode(json.dumps(data).encode()).decode(),
        "signature": base64.b64encode(b"x" * 384).decode(),
    }


def upload(env, document, headers=ADMIN):
    return env.client.post("/v1/operator-grants", json=document, headers=headers)


def test_upload_and_list(env):
    document = unsigned(groups=["web", "db", "web"])
    for headers in (VIEWER, OPERATOR):
        assert upload(env, document, headers).status_code == 403
    response = upload(env, document)
    assert response.status_code == 201, response.text
    assert response.json()["signature_verified"] is False
    assert sorted(row["host_group"] for row in response.json()["grants"]) == ["db", "web"]
    assert upload(env, document).status_code == 409
    listed = env.client.get("/v1/operator-grants?limit=1", headers=VIEWER).json()
    assert listed["items"][0]["payload"] == document["payload"] and listed["next_cursor"]
    rest = env.client.get(f"/v1/operator-grants?cursor={listed['next_cursor']}", headers=VIEWER)
    assert len(rest.json()["items"]) == 1
    audited = [row for row in env.all(AuditLog) if row.action == "operator_grant.create"]
    assert len(audited) == 2


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "other"},
        {"extra": 1},
        {"groups": []},
        {"groups": [" web"]},
        {"issued_at": 1.5},
        {"issued_at": True},
        {"expires_at": 0},
        {"issued_at": 2**39, "expires_at": 2**39 + 60},
        {"rules": [{"actions": [], "scope": "all", "windows": None}]},
        {"rules": [{"actions": ["reboot"], "scope": "all"}]},
        {"rules": [{"actions": ["reboot"], "scope": "all", "windows": []}]},
        {"rules": [{"actions": ["reboot"], "scope": "all", "windows": [{**WINDOW, "x": 1}]}]},
        {"rules": RULES * 11},
    ],
)
def test_upload_checks_the_structure(env, changes):
    assert upload(env, unsigned(**changes)).status_code == 422
    assert not env.all(OperatorGrant)


@pytest.mark.parametrize(
    "change",
    [
        {"payload": "not base64!"},
        {"payload": base64.b64encode(b"\xff").decode()},
        {"payload": base64.b64encode(b"[" * 10000).decode()},
        {"payload": "A" * 30000},
        {"signature": ""},
        {"key": "x"},
    ],
)
def test_upload_rejects_bad_envelopes(env, change):
    assert upload(env, {**unsigned(), **change}).status_code == 422


def test_checkin_hands_out_the_newest_grant(env):
    host_id, auth = env.agent()
    now = int(time.time())
    older = unsigned(issued_at=now - 100)
    newer = unsigned(issued_at=now - 50, expires_at=now - 1)
    for document in (newer, older, unsigned(groups=["db"])):
        assert upload(env, document).status_code == 201

    def dispatch(task_type):
        url = f"/v1/hosts/{host_id}/tasks"
        assert env.client.post(url, json={"task_type": task_type}, headers=ADMIN).status_code == 201
        given = env.checkin(auth).json()["task"]
        assert env.result(auth, given["id"]).status_code == 200
        return given["grant"]

    # Even expired: the host reports why it refuses.
    assert dispatch("apply_patches") == newer
    assert dispatch("reboot") == newer
    assert dispatch("refresh_inventory") is None


def test_host_reports_its_grant_group(env):
    host_id, auth = env.agent()
    assert env.client.get(f"/v1/hosts/{host_id}", headers=VIEWER).json()["grant_group"] is None
    env.checkin(auth, facts={**FACTS, "grant_group": "db"})
    listed = env.client.get("/v1/hosts", headers=VIEWER).json()["items"][0]
    assert (listed["host_group"], listed["grant_group"]) == ("web", "db")
    env.checkin(auth)
    assert env.all(Host)[0].grant_group is None


def test_expiry_is_notified_once(env):
    _, auth = env.agent()

    def tick(at):
        with env.sessions() as session:
            fleet.run_tick(session, at, env.settings)
        return [
            row
            for row in env.all(Notification)
            if row.metadata_json["notification_kind"] == "fleet_grant_expiry"
        ]

    now = now_utc()
    upload(env, unsigned(groups=["web"], expires_at=int(time.time()) + 20 * 86400))
    # Nobody requires a grant yet, then one that is still far from expiring.
    assert not tick(now + timedelta(days=10))
    env.checkin(auth, facts={**FACTS, "grant_group": "web"})
    assert not tick(now)
    [notification] = tick(now + timedelta(days=7))
    assert notification.severity.value == "medium" and "expires soon" in notification.subject
    assert len(tick(now + timedelta(days=30))) == 1
    # A renewal replaces the old grant, and is watched in turn.
    issued = int(time.time()) + 1
    upload(env, unsigned(issued_at=issued, expires_at=issued + 60 * 86400))
    assert len(tick(now + timedelta(days=30))) == 1
    assert len(tick(now + timedelta(days=61))) == 2


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is not available")
def test_signed_grant_through_the_tower(env, keys, tmp_path):  # noqa: F811
    """The real agent against the real API with a document from the signing tool."""

    class Client:
        def post(self, path, body, credential=None):
            headers = {"Content-Type": "application/json"}
            if credential:
                headers["Authorization"] = f"Bearer {credential}"
            response = env.client.post(path, content=body, headers=headers)
            return response.status_code, response.json()

    (tmp_path / "rules.json").write_text(json.dumps(RULES))
    out = tmp_path / "grant.json"
    arguments = ["grant", "--private", keys[0][0], "--rules", str(tmp_path / "rules.json")]
    arguments += ["--group", "web", "--days", "30", "--out", str(out)]
    assert operator_sign.main(arguments) == 0
    assert upload(env, json.loads(out.read_text())).status_code == 201

    rig = Rig(tmp_path / "host")
    rig.client = Client()
    rig.config.update(operator_keys=[keys[0][1]], grant_group="web")
    rig.wall = time.time()
    os.unlink(rig.paths.credential)
    rig.agent().enroll(env.token())
    rig.run()
    host = env.all(Host)[0]
    assert host.grant_group == "web"
    url = f"/v1/hosts/{host.id}/tasks"
    response = env.client.post(url, json={"task_type": "apply_patches"}, headers=ADMIN)
    assert response.status_code == 201
    rig.run()
    [done] = env.all(HostTask)
    assert (done.status, done.error) == ("succeeded", None)
    assert rig.state()["grant_issued_at"] > 0
