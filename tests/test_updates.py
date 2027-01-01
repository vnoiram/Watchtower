"""The tower side of agent self-updates, and one update of the real agent through it."""

# ruff: noqa: F811 - pytest fixtures imported from other modules

import base64
import hashlib
import json
import shutil
import sys
import time
import urllib.request
from datetime import timedelta

import pytest
from sqlalchemy import event

from agent import watchtower_agent as wa
from api.app.config import get_settings
from api.app.database import get_db
from api.app.main import app
from api.app.models import AgentRelease, AuditLog
from api.app.services import fleet
from scripts import operator_sign
from tests.test_agent import FakeSystem, Rig
from tests.test_agent_grants import keys  # noqa: F401
from tests.test_agent_update import CURRENT, NEW_SOURCE, NEWER, SOURCE, WRAPPER
from tests.test_fleet_api import ADMIN, FACTS, OPERATOR, VIEWER, Env
from tests.test_fleet_planner import (  # noqa: F401
    START,
    add_host,
    add_policy,
    db,
    finish,
    minutes,
    planned,
    tasks,
    tick,
)
from tests.test_windows_agent import ADMIN_TOKEN, tower  # noqa: F401


def upload_body(version="9.0.0", content=b"print()\n", **changes):
    """The tower does not check signatures."""
    payload = {
        "type": "watchtower-agent-release",
        "version": version,
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "issued_at": int(time.time()),
        **changes,
    }
    return {
        "payload": base64.b64encode(json.dumps(payload).encode()).decode(),
        "signature": base64.b64encode(b"x" * 384).decode(),
        "content": base64.b64encode(content).decode(),
    }


# ---------------------------------------------------------------- API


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


def upload(env, body, headers=ADMIN):
    return env.client.post("/v1/agent-releases", json=body, headers=headers)


def download(env, auth, version):
    return env.client.post("/v1/agent/release", json={"version": version}, headers=auth)


def test_upload(env):
    body = upload_body(content=b"a" * wa.MAX_RELEASE)
    assert upload(env, body, {}).status_code == 401
    for headers in (VIEWER, OPERATOR):
        assert upload(env, body, headers).status_code == 403
    response = upload(env, body)
    assert response.status_code == 201, response.text
    assert response.json()["size"] == wa.MAX_RELEASE and "content" not in response.json()
    assert upload(env, upload_body(content=b"other")).status_code == 409
    [row] = env.all(AgentRelease)
    assert row.content == b"a" * wa.MAX_RELEASE and row.payload == body["payload"]
    assert [row.action for row in env.all(AuditLog)].count("agent_release.create") == 1


@pytest.mark.parametrize(
    "body",
    [
        upload_body(size=7),
        upload_body(sha256="0" * 64),
        {**upload_body(), "content": base64.b64encode(b"other!\n\n").decode()},
        {**upload_body(), "content": "!!!"},
        {**upload_body(), "signature": ""},
        {**upload_body(), "extra": 1},
        upload_body(type="watchtower-grant"),
        upload_body(version="1.2"),
        upload_body(version="01.2.3"),
        upload_body(version="1.2.10000"),
        upload_body(content=b""),
        upload_body(content=b"a" * (wa.MAX_RELEASE + 1)),
    ],
)
def test_upload_rejects(env, body):
    assert upload(env, body).status_code == 422
    assert not env.all(AgentRelease)


def test_list_releases_without_loading_the_files(env):
    for version in ("0.4.0", "0.5.0", "0.6.0"):
        assert upload(env, upload_body(version)).status_code == 201
    assert env.client.get("/v1/agent-releases").status_code == 401
    statements = []

    def record(connection, cursor, statement, *args):
        statements.append(statement)

    event.listen(env.engine, "before_cursor_execute", record)
    first = env.client.get("/v1/agent-releases?limit=2", headers=VIEWER).json()
    rest = env.client.get(
        f"/v1/agent-releases?limit=2&cursor={first['next_cursor']}", headers=VIEWER
    ).json()
    event.remove(env.engine, "before_cursor_execute", record)
    items = first["items"] + rest["items"]
    assert [item["version"] for item in items] == ["0.4.0", "0.5.0", "0.6.0"]
    assert rest["next_cursor"] is None
    assert set(items[0]) == {"id", "version", "sha256", "size", "created_by", "created_at"}
    queries = [statement for statement in statements if "agent_releases" in statement]
    assert len(queries) == 2 and not any("content" in query for query in queries)


def test_upload_body_is_bounded_before_authentication(env):
    body = {**upload_body(), "content": "A" * (1024 * 1024)}
    assert upload(env, body, {}).status_code == 413


def test_agent_downloads_the_release(env):
    _, auth = env.agent()
    upload(env, upload_body(content=b"\x00\xff"))
    response = download(env, auth, "9.0.0")
    assert base64.b64decode(response.json()["content"]) == b"\x00\xff"
    assert download(env, auth, "9.0.1").status_code == 404
    assert download(env, {}, "9.0.0").status_code == 401
    assert download(env, ADMIN, "9.0.0").status_code == 401


def test_largest_release_fits_in_one_response(env):
    _, auth = env.agent()
    upload(env, upload_body(content=b"a" * wa.MAX_RELEASE))
    assert len(download(env, auth, "9.0.0").content) <= wa.MAX_RESPONSE


def test_manual_task_carries_the_highest_release(env):
    host_id, auth = env.agent()
    assert env.task(host_id, "update_agent").status_code == 409
    for version in ("0.9.0", "0.10.0", "0.2.0"):
        assert upload(env, upload_body(version)).status_code == 201
    assert env.task(host_id, "update_agent", parameters={"x": 1}).status_code == 422
    assert env.task(host_id, "update_agent").status_code == 201
    given = env.checkin(auth).json()["task"]
    assert given["grant"] is None
    assert json.loads(base64.b64decode(given["release"]["payload"]))["version"] == "0.10.0"
    assert sorted(given["release"]) == ["payload", "signature"]
    assert env.result(auth, given["id"]).status_code == 200
    env.task(host_id, "reboot")
    assert env.checkin(auth).json()["task"]["release"] is None


def test_hosts_say_whether_they_update_themselves(env):
    host_id, auth = env.agent()

    def shown():
        return env.client.get(f"/v1/hosts/{host_id}", headers=VIEWER).json()["self_update"]

    assert shown() is False
    env.checkin(auth, facts={**FACTS, "self_update": True})
    assert shown() is True
    env.checkin(auth)
    assert shown() is False


def test_policy_field(env):
    created = env.policy().json()
    assert created["update_agent"] is False
    url = f"/v1/patch-policies/{created['id']}"
    patched = env.client.patch(url, json={"update_agent": True}, headers=ADMIN)
    assert patched.json()["update_agent"] is True
    assert env.client.patch(url, json={"update_agent": None}, headers=ADMIN).status_code == 422


# ---------------------------------------------------------------- planner


def add_release(db, version="0.10.0"):
    db.add(
        AgentRelease(
            version=version,
            sha256="0" * 64,
            size=1,
            payload="p",
            signature="s",
            content=b"x",
            created_by="x",
        )
    )
    db.commit()


def add_agent(db, name, ring=0, **changes):
    values = {"self_update": True, "agent_version": "0.9.0", **changes}
    return add_host(db, name, ring, **values)


def types(db, host):
    return [task.task_type for task in tasks(db, host)]


def idle():
    return {"pending_updates": 0, "security_updates": 0}


def test_update_comes_before_patching(db):
    add_release(db)
    host = add_agent(db, "a")
    add_policy(db, update_agent=True)
    tick(db, minutes(1), online=[host])
    (first,) = tasks(db)
    assert (first.task_type, first.parameters) == ("update_agent", {})
    assert fleet.aware(first.expires_at) == minutes(180)
    finish(db, host, "succeeded", minutes(2))
    tick(db, minutes(3), online=[host])
    tick(db, minutes(4), online=[host])
    assert types(db, host) == ["update_agent", "apply_patches"]


def test_hosts_that_did_not_opt_in_are_only_patched(db):
    add_release(db)
    hosts = [
        add_agent(db, "not-opted-in", self_update=False),
        add_agent(db, "current", agent_version="0.10.0"),
        add_agent(db, "newer", agent_version="1.0.0"),
        add_agent(db, "unknown", agent_version="dev"),
        add_agent(db, "none", agent_version=None),
    ]
    add_policy(db, update_agent=True)
    tick(db, minutes(1), online=hosts)
    assert {task.task_type for task in tasks(db)} == {"apply_patches"}
    assert len(tasks(db)) == len(hosts)


def test_a_host_without_patch_work_is_updated(db):
    add_release(db)
    host = add_agent(db, "a", **idle())
    stale = add_agent(db, "b", inventory_at=START - timedelta(days=2), **idle())
    add_policy(db, update_agent=True)
    tick(db, minutes(1), online=[host, stale])
    assert planned(db) == ["a"]
    finish(db, host, "succeeded", minutes(2))
    tick(db, minutes(3), online=[host, stale])
    assert types(db, host) == ["update_agent"]


@pytest.mark.parametrize("policy,release", [(False, True), (True, False)])
def test_nothing_changes_without_the_policy_flag_or_a_release(db, policy, release):
    if release:
        add_release(db)
    busy, quiet = add_agent(db, "a"), add_agent(db, "b", **idle())
    later = add_agent(db, "c", ring=1)
    add_policy(db, update_agent=policy)
    tick(db, minutes(1), online=[busy, quiet, later])
    assert planned(db) == ["a"] and types(db, busy) == ["apply_patches"]
    finish(db, busy, "succeeded", minutes(2))
    tick(db, minutes(32), online=[busy, quiet, later])
    assert planned(db) == ["a", "c"]


def test_higher_rings_wait_for_update_and_patches(db):
    add_release(db)
    first, second = add_agent(db, "a"), add_agent(db, "b", ring=1, self_update=False)
    add_policy(db, update_agent=True)
    both = [first, second]
    tick(db, minutes(1), online=both)
    finish(db, first, "succeeded", minutes(2))
    # The update alone does not open the next ring, however long ago it was.
    first.inventory_at = START - timedelta(days=2)
    tick(db, minutes(40), online=both)
    assert planned(db) == ["a"]
    first.inventory_at = minutes(40)
    tick(db, minutes(41), online=both)
    assert types(db, first) == ["update_agent", "apply_patches"] and not tasks(db, second)
    finish(db, first, "succeeded", minutes(50))
    tick(db, minutes(79), online=both)
    assert not tasks(db, second)
    tick(db, minutes(80), online=both)
    assert types(db, second) == ["apply_patches"]


def test_soak_after_an_update_without_patch_work(db):
    add_release(db)
    first, second = add_agent(db, "a", **idle()), add_agent(db, "b", ring=1)
    add_policy(db, update_agent=True)
    tick(db, minutes(1), online=[first, second])
    assert planned(db) == ["a"]
    finish(db, first, "succeeded", minutes(10))
    tick(db, minutes(39), online=[first, second])
    assert planned(db) == ["a"]
    tick(db, minutes(40), online=[first, second])
    assert types(db, second) == ["update_agent"]


def test_a_failed_update_halts_the_policy(db):
    add_release(db)
    first, second = add_agent(db, "a"), add_agent(db, "b", ring=1)
    policy = add_policy(db, update_agent=True)
    tick(db, minutes(1), online=[first, second])
    finish(db, first, "failed", minutes(2))
    tick(db, minutes(3), online=[first, second])
    assert policy.halted_at is not None
    assert planned(db) == ["a"]


def test_a_failed_update_keeps_higher_rings_closed_after_patching(db):
    add_release(db)
    first, second = add_agent(db, "a"), add_agent(db, "b", ring=1)
    add_policy(db, update_agent=True, max_failures=2)
    both = [first, second]
    tick(db, minutes(1), online=both)
    finish(db, first, "failed", minutes(2))
    tick(db, minutes(3), online=both)
    finish(db, first, "succeeded", minutes(4))
    tick(db, minutes(90), online=both)
    assert types(db, first) == ["update_agent", "apply_patches"] and not tasks(db, second)


def test_no_updates_in_urgent_windows(db):
    add_release(db)
    host = add_agent(db, "a", kev_count=1, exposures_at=START + timedelta(days=1))
    policy = add_policy(db, update_agent=True, kev_action="apply", window_days=[])
    tick(db, minutes(1), online=[host])
    assert policy.urgent_until is not None
    assert types(db, host) == ["apply_patches"]


def test_run_now_updates(db):
    add_release(db)
    host = add_agent(db, "a")
    add_policy(
        db,
        update_agent=True,
        window_days=[],
        override_started_at=START,
        override_until=minutes(60),
    )
    tick(db, minutes(1), online=[host])
    assert types(db, host) == ["update_agent"]


# ---------------------------------------------------------------- end to end


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is not available")
def test_agent_updates_itself_through_the_tower(tower, keys, tmp_path):  # noqa: F811
    """The real API over HTTP, a release from the signing tool, and real agent files."""
    url = tower[0]
    admin = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

    def call(method, path, body=None):
        client = wa.HttpClient(url, None)
        if method == "post":
            return client.post(path, json.dumps(body).encode(), ADMIN_TOKEN)
        with urllib.request.urlopen(urllib.request.Request(url + path, headers=admin)) as reply:
            return reply.status, json.load(reply)

    source = tmp_path / "next.py"
    source.write_bytes(NEW_SOURCE)
    out = tmp_path / "release.json"
    arguments = ["release", "--private", keys[0][0], "--agent", str(source), "--out", str(out)]
    assert operator_sign.main(arguments) == 0
    assert call("post", "/v1/agent-releases", json.loads(out.read_text()))[0] == 201

    rig = Rig(tmp_path / "host")
    program = rig.root / "watchtower_agent.py"
    program.write_bytes(SOURCE)
    rig.config.update(server_url=url, operator_keys=[keys[0][1]], grant_group="web")
    rig.config["allow_actions"].append("update_agent")
    wa.ensure_dir(str(rig.root / "etc/watchtower-agent"))
    wa.atomic_write(rig.paths.config, json.dumps(rig.config))
    wrapper = tmp_path / "wrapper.py"
    wrapper.write_text(WRAPPER)
    fake = FakeSystem()

    def run_file(path, command):
        argv = [sys.executable, "-I", str(wrapper), path, str(rig.root), command]
        return wa.run_command(argv, 120)

    def system(argv, timeout, env=None):
        return run_file(argv[2], "trial") if argv[-1] == "trial" else fake(argv, timeout, env)

    rig.system = system
    rig.client = wa.HttpClient(url, None)
    rig.wall = time.time()
    (rig.root / "var/lib/watchtower-agent/credential").unlink()
    new_host = {"label": "t", "host_group": "web", "ring": 0}
    status, data = call("post", "/v1/hosts/enrollment-tokens", new_host)
    assert status == 201
    rig.agent().enroll(data["token"])

    def agent():
        built = rig.agent()
        built.program = str(program)
        return built

    agent().run()
    [host] = call("get", "/v1/hosts")[1]["items"]
    assert (host["agent_version"], host["self_update"]) == (CURRENT, True)
    task = {"task_type": "update_agent"}
    assert call("post", f"/v1/hosts/{host['id']}/tasks", task)[0] == 201
    agent().run()
    assert program.read_bytes() == NEW_SOURCE
    assert (rig.root / "watchtower_agent.py.previous").read_bytes() == SOURCE
    assert call("get", "/v1/host-tasks")[1]["items"][0]["status"] == "dispatched"

    # The next timer run is the new file.
    outcome = run_file(str(program), "run")
    assert outcome.returncode == 0, outcome.output
    [done] = call("get", "/v1/host-tasks")[1]["items"]
    assert (done["status"], done["error"]) == ("succeeded", None)
    assert done["result"] == {"from_version": CURRENT, "to_version": NEWER}
    [host] = call("get", "/v1/hosts")[1]["items"]
    assert host["agent_version"] == NEWER
