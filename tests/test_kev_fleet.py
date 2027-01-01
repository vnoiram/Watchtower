"""Exposures in the fleet tick: notifications, urgent windows and the API."""

import re
from datetime import date, timedelta

import pytest
from sqlalchemy import event, select

from api.app.models import (
    AdvisoryFix,
    AuditLog,
    Host,
    HostExposure,
    IntelFetch,
    KevEntry,
    Notification,
    PatchPolicy,
    now_utc,
)
from api.app.services import fleet
from tests.test_fleet_api import ADMIN, FACTS, VIEWER, env  # noqa: F401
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

CVE = "CVE-2026-1000"
DAY = 24 * 60
VULNERABLE = {
    "updates": [{"name": "openssl", "current": "1.0-1", "candidate": "1.0-2", "security": True}]
}
PATCHED = {"updates": []}


def catalogue(session, ransomware=True, cve=CVE, package="openssl"):
    session.add(
        KevEntry(
            cve=cve,
            vendor="OpenSSL",
            product="OpenSSL",
            name="OpenSSL Buffer Overflow Vulnerability",
            date_added=date(2026, 3, 1),
            due_date=date(2026, 3, 22),
            ransomware=ransomware,
        )
    )
    session.add(AdvisoryFix(cve=cve, platform="Debian:12", package=package, fixed_version="1.0-2"))
    session.commit()


def vulnerable(session, name, ring=0, **values):
    return add_host(
        session,
        name,
        ring,
        os_id="debian",
        os_version="12",
        **{"inventory": VULNERABLE, **values},
    )


def patched(session, host, now):
    host.inventory, host.inventory_at, host.security_updates = PATCHED, now, 0
    session.commit()


def kinds(session):
    return [
        n.metadata_json["notification_kind"]
        for n in session.scalars(select(Notification).order_by(Notification.created_at))
    ]


# Tuesday noon: outside the Monday window of the default policy.
LATER = minutes(DAY + 600)


def apply_policy(session, **values):
    return add_policy(session, **{"kev_action": "apply", **values})


def test_exposure_is_recorded_and_notified_once(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a")
    for offset in (1, 2, 3):
        tick(db, minutes(offset), online=[host])
    assert host.kev_count == 1
    (row,) = db.scalars(select(HostExposure))
    assert (row.cve, row.package) == (CVE, "openssl")
    assert kinds(db) == ["fleet_kev_exposure"]
    note = db.scalar(select(Notification))
    assert note.severity.value == "critical"
    assert CVE in note.body and "openssl" in note.body and "Ransomware" in note.body


def test_exposures_are_updated_in_place(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a")
    tick(db, minutes(1), online=[host])
    first = db.scalar(select(HostExposure)).id
    host.inventory_at = minutes(10)
    db.commit()
    tick(db, minutes(11), online=[host])
    assert db.scalar(select(HostExposure)).id == first
    patched(db, host, minutes(20))
    tick(db, minutes(21), online=[host])
    assert host.kev_count == 0 and db.scalars(select(HostExposure)).all() == []


def test_unchanged_hosts_are_not_recomputed(db):  # noqa: F811
    host = vulnerable(db, "a")
    tick(db, minutes(1), online=[host])
    catalogue(db)
    tick(db, minutes(2), online=[host])
    assert host.kev_count == 0
    # New advisory data is announced by the intel process.
    db.add(IntelFetch(source="sync", key="changed", fetched_at=minutes(3), status=200))
    db.commit()
    tick(db, minutes(4), online=[host])
    assert host.kev_count == 1


def test_many_hosts_make_one_summary(db):  # noqa: F811
    catalogue(db)
    hosts = [vulnerable(db, f"host{n:02}") for n in range(12)]
    tick(db, minutes(1), online=hosts)
    (note,) = db.scalars(select(Notification))
    assert note.subject.endswith("12 hosts") and "2 more" in note.body


def test_one_failing_host_does_not_stop_the_others(db, monkeypatch):  # noqa: F811
    catalogue(db)
    broken, fine = vulnerable(db, "a"), vulnerable(db, "b")
    real = fleet.exposure.refresh_host

    def refresh(session, host, now, kev):
        if host.hostname == "a":
            raise RuntimeError("boom")
        real(session, host, now, kev)

    monkeypatch.setattr(fleet.exposure, "refresh_host", refresh)
    tick(db, minutes(1), online=[broken, fine])
    assert (broken.kev_count, fine.kev_count) == (0, 1)
    # It is not retried until something changes, so it cannot crowd out other hosts.
    assert broken.exposures_at is not None


def test_batch_limit(db, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fleet, "EXPOSURE_BATCH", 2)
    catalogue(db)
    hosts = [vulnerable(db, name) for name in "abc"]
    tick(db, minutes(1), online=hosts)
    assert sum(host.kev_count for host in hosts) == 2
    tick(db, minutes(2), online=hosts)
    assert sum(host.kev_count for host in hosts) == 3


def test_notify_policy_opens_no_window(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    add_policy(db)
    tick(db, LATER, online=[host])
    assert tasks(db) == [] and db.scalar(select(PatchPolicy)).urgent_until is None


def test_urgent_window_targets_only_exposed_hosts(db):  # noqa: F811
    catalogue(db)
    exposed = vulnerable(db, "exposed", seen=LATER, inventory_at=LATER)
    # Has updates, but none that is known to be exploited.
    other = add_host(db, "other", seen=LATER, inventory_at=LATER)
    policy = apply_policy(db, reboot="never", restart_services=False)
    tick(db, LATER, online=[exposed, other])
    assert planned(db) == ["exposed"]
    (task,) = tasks(db)
    assert task.parameters == {"scope": "security", "restart_services": False, "reboot": "never"}
    assert fleet.aware(task.expires_at) == LATER + timedelta(minutes=180)
    assert fleet.aware(policy.urgent_until) == LATER + timedelta(minutes=180)
    assert "fleet_policy_urgent" in kinds(db)
    assert db.scalar(select(AuditLog).where(AuditLog.action == "patch_policy.urgent"))


@pytest.mark.parametrize(
    "host_values",
    [
        {"seen": START - timedelta(days=2)},
        {"inventory_at": START - timedelta(days=2)},
        {"inventory": PATCHED},
    ],
)
def test_no_urgent_window_without_a_reachable_exposed_host(db, host_values):  # noqa: F811
    catalogue(db)
    values = {"seen": LATER, "inventory_at": LATER, **host_values}
    vulnerable(db, "a", **values)
    policy = apply_policy(db)
    fleet.run_tick(db, LATER, fleet.Settings(_env_file=None, fleet_actions_enabled=True))
    db.expire_all()
    assert tasks(db) == [] and policy.urgent_started_at is None


def test_urgent_needs_actions_enabled(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    policy = apply_policy(db)
    off = fleet.Settings(_env_file=None, fleet_actions_enabled=False)
    tick(db, LATER, off, online=[host])
    assert host.kev_count == 1 and policy.urgent_started_at is None and tasks(db) == []


def test_urgent_windows_are_a_day_apart(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    policy = apply_policy(db, max_failures=3)
    start = LATER
    tick(db, start, online=[host])
    finish(db, host, "failed", start + timedelta(minutes=5))
    # A failed run is tried again, but not before a day has passed.
    for hours in (1, 4, 23):
        now = start + timedelta(hours=hours)
        host.inventory_at = now
        tick(db, now, online=[host])
    assert len(tasks(db)) == 1
    now = start + timedelta(hours=24)
    host.inventory_at = now
    tick(db, now, online=[host])
    assert len(tasks(db)) == 2 and fleet.aware(policy.urgent_started_at) == now
    assert kinds(db).count("fleet_kev_exposure") == 1


def patch_run(session, host, reboot_required=False, status="succeeded", **policy_values):
    """Open an urgent window, finish its task and leave the update pending."""
    policy = apply_policy(session, **policy_values)
    tick(session, LATER, online=[host])
    finish(session, host, status, LATER + timedelta(minutes=5))
    host.reboot_required = reboot_required
    session.commit()
    return policy


def next_day(session, *hosts, days=1):
    now = LATER + timedelta(days=days)
    for host in hosts:
        host.inventory_at = now
    tick(session, now, online=hosts)


def test_success_that_clears_nothing_does_not_reopen(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    policy = patch_run(db, host)
    for days in (1, 2):
        next_day(db, host, days=days)
    assert len(tasks(db)) == 1 and fleet.aware(policy.urgent_started_at) == LATER
    assert kinds(db).count("fleet_policy_urgent") == 1


def test_new_exposure_reopens_after_success(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    patch_run(db, host)
    catalogue(db, cve="CVE-2026-1001")
    next_day(db, host)
    assert host.kev_count == 2 and len(tasks(db)) == 2


def test_pending_reboot_keeps_the_host_eligible(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    patch_run(db, host, reboot_required=True)
    next_day(db, host)
    assert len(tasks(db)) == 2


def test_widened_scope_makes_the_host_eligible_again(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER)
    policy = patch_run(db, host)
    policy.scope = "all"
    db.commit()
    next_day(db, host)
    assert len(tasks(db)) == 2


def test_settled_host_does_not_block_higher_rings(db):  # noqa: F811
    catalogue(db)
    canary = vulnerable(db, "canary", seen=LATER, inventory_at=LATER)
    second = vulnerable(db, "second", 1, seen=START, inventory_at=LATER)
    patch_run(db, canary)
    next_day(db, canary, second)
    assert planned(db) == ["canary", "second"]


def test_outdated_exposures_do_not_start_urgent_patching(db, monkeypatch):  # noqa: F811
    # The check of a new inventory can be late: the batch is limited and hosts can be locked.
    monkeypatch.setattr(fleet, "EXPOSURE_BATCH", 0)
    catalogue(db)
    late = vulnerable(
        db,
        "late",
        seen=LATER,
        inventory_at=LATER,
        exposures_at=LATER - timedelta(minutes=1),
        kev_count=1,
    )
    policy = apply_policy(db)
    tick(db, LATER, online=[late])
    assert tasks(db) == [] and policy.urgent_started_at is None
    current = vulnerable(
        db, "current", seen=LATER, inventory_at=LATER, exposures_at=LATER, kev_count=1
    )
    tick(db, LATER, online=[late, current])
    assert planned(db) == ["current"]


@pytest.mark.parametrize("kev_action", ["notify", "apply"])
def test_idle_planning_does_not_read_inventories(db, kev_action):  # noqa: F811
    host = vulnerable(db, "a", seen=LATER, inventory_at=LATER, exposures_at=LATER)
    policy = add_policy(db, kev_action=kev_action)
    statements = []

    def record(conn, cursor, statement, *args):
        statements.append(statement)

    event.listen(db.get_bind(), "before_cursor_execute", record)
    assert fleet.plan_policy(db, policy.id, LATER, fleet.Settings(_env_file=None)) == 0
    assert statements and host.kev_count == 0
    assert not [s for s in statements if re.search(r"hosts\.inventory\b", s)]


def test_regular_window_comes_before_urgent(db):  # noqa: F811
    catalogue(db)
    host = vulnerable(db, "a")
    other = add_host(db, "b", inventory={})
    policy = apply_policy(db)
    tick(db, minutes(1), online=[host, other])
    assert planned(db) == ["a", "b"] and policy.urgent_started_at is None


def test_urgent_rings_wait_for_the_canary(db):  # noqa: F811
    catalogue(db)
    canary = vulnerable(db, "canary", seen=LATER, inventory_at=LATER)
    second = vulnerable(db, "second", 1, seen=LATER, inventory_at=LATER)
    apply_policy(db)
    both = [canary, second]
    tick(db, LATER, online=both)
    assert planned(db) == ["canary"]
    done = LATER + timedelta(minutes=5)
    finish(db, canary, "succeeded", done)
    tick(db, done + timedelta(minutes=29), online=both)
    assert planned(db) == ["canary"]
    tick(db, done + timedelta(minutes=30), online=both)
    assert planned(db) == ["canary", "second"]


def test_unevaluated_canary_holds_back_urgent(db, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fleet, "EXPOSURE_BATCH", 1)
    catalogue(db)
    second = vulnerable(db, "second", 1, seen=LATER, inventory_at=LATER, exposures_at=None)
    canary = vulnerable(
        db,
        "canary",
        seen=LATER,
        inventory_at=LATER,
        exposures_at=LATER - timedelta(minutes=1),
    )
    apply_policy(db)
    tick(db, LATER, online=[second, canary])
    assert planned(db) == []


def test_urgent_breaker_halts_and_closes(db):  # noqa: F811
    catalogue(db)
    canary = vulnerable(db, "canary", seen=LATER, inventory_at=LATER)
    second = vulnerable(db, "second", 1, seen=LATER, inventory_at=LATER)
    policy = apply_policy(db)
    tick(db, LATER, online=[canary, second])
    finish(db, canary, "failed", LATER + timedelta(minutes=5))
    tick(db, LATER + timedelta(minutes=6), online=[canary, second])
    assert policy.halted_at is not None and policy.urgent_until is None
    assert planned(db) == ["canary"]
    # Resuming does not open another window straight away.
    policy.halted_at, policy.resumed_at = None, LATER + timedelta(minutes=10)
    db.commit()
    tick(db, LATER + timedelta(minutes=11), online=[canary, second])
    assert planned(db) == ["canary"] and policy.urgent_until is None


def test_urgent_concurrency(db):  # noqa: F811
    catalogue(db)
    hosts = [vulnerable(db, name, seen=LATER, inventory_at=LATER) for name in "abc"]
    apply_policy(db, max_concurrent=1)
    tick(db, LATER, online=hosts)
    assert len(tasks(db)) == 1


def test_api(env):  # noqa: F811
    host_id, agent = env.agent()
    body = {
        "facts": {**FACTS, "os_version": "12"},
        "inventory": {
            "updates": [
                {
                    "name": "libssl3",
                    "current": "1.0-1",
                    "candidate": "1.0-2",
                    "security": True,
                    "source": "openssl",
                    "cves": ["CVE-2026-2000", "x", 5, "CVE-2026-2000", "CVE-2026-1"],
                }
            ]
        },
    }
    assert env.client.post("/v1/agent/checkin", json=body, headers=agent).status_code == 200
    (host,) = env.all(Host)
    assert host.inventory["updates"][0]["cves"] == ["CVE-2026-2000"]

    status = env.client.get("/v1/hosts/intel-status", headers=VIEWER).json()
    assert status == {
        "last_synced_at": None,
        "kev_entries": 0,
        "kev_sync_enabled": True,
        "stale": True,
    }
    summary = env.client.get("/v1/hosts/summary", headers=VIEWER).json()
    assert summary["with_kev"] == 0 and summary["kev_data_stale"] is True

    with env.sessions() as session:
        catalogue(session)
        session.add(IntelFetch(source="sync", key="kev", fetched_at=now_utc(), status=200))
        session.commit()
        fleet.run_tick(session, now_utc(), env.settings)

    detail = env.client.get(f"/v1/hosts/{host_id}", headers=VIEWER).json()
    assert detail["kev_count"] == 1
    assert [(e["cve"], e["package"], e["due_date"]) for e in detail["exposures"]] == [
        (CVE, "openssl", "2026-03-22")
    ]
    assert env.client.get("/v1/hosts/summary", headers=VIEWER).json()["with_kev"] == 1
    assert env.client.get("/v1/hosts/intel-status", headers=VIEWER).json()["stale"] is False
    for kev, count in (("true", 1), ("false", 0)):
        listed = env.client.get(f"/v1/hosts?kev={kev}", headers=VIEWER).json()["items"]
        assert len(listed) == count
    assert env.client.get("/v1/hosts/intel-status").status_code == 401


def test_disabled_feed_sync_is_not_stale(env):  # noqa: F811
    env.settings.kev_sync_enabled = False
    status = env.client.get("/v1/hosts/intel-status", headers=VIEWER).json()
    assert status["kev_sync_enabled"] is False and status["stale"] is False
    summary = env.client.get("/v1/hosts/summary", headers=VIEWER).json()
    assert summary["kev_sync_enabled"] is False and summary["kev_data_stale"] is False


def test_old_agent_payload(env):  # noqa: F811
    _, agent = env.agent()
    inventory = {"updates": [{"name": "vim", "current": "1", "candidate": "2"}]}
    body = {"facts": FACTS, "inventory": inventory}
    assert env.client.post("/v1/agent/checkin", json=body, headers=agent).status_code == 200
    (host,) = env.all(Host)
    assert host.inventory["updates"] == [
        {"name": "vim", "current": "1", "candidate": "2", "security": False}
    ]


def test_reenrollment_forgets_exposures(env):  # noqa: F811
    host_id, _ = env.agent()
    with env.sessions() as session:
        host = session.scalar(select(Host))
        host.kev_count = 1
        session.add(
            HostExposure(host_id=host.id, cve=CVE, package="openssl", first_seen_at=now_utc())
        )
        session.commit()
    assert env.client.post(f"/v1/hosts/{host_id}/revoke", headers=ADMIN).status_code == 200
    env.agent()
    assert env.all(HostExposure) == [] and env.all(Host)[0].kev_count == 0


@pytest.mark.parametrize(
    "change", [{"enabled": False}, {"host_group": "db"}, {"kev_action": "notify"}]
)
def test_policy_change_closes_the_urgent_window(env, change):  # noqa: F811
    created = env.policy(kev_action="apply")
    assert created.status_code == 201 and created.json()["urgent_until"] is None
    with env.sessions() as session:
        policy = session.scalar(select(PatchPolicy))
        policy.urgent_started_at = now_utc()
        policy.urgent_until = now_utc() + timedelta(hours=1)
        session.commit()
    url = f"/v1/patch-policies/{created.json()['id']}"
    unrelated = env.client.patch(url, json={"max_concurrent": 2}, headers=ADMIN).json()
    assert unrelated["urgent_until"]
    closed = env.client.patch(url, json=change, headers=ADMIN).json()
    assert closed["urgent_until"] is None and closed["urgent_started_at"]


def test_kev_action_is_validated(env):  # noqa: F811
    assert env.policy(kev_action="reboot").status_code == 422
    assert env.policy().json()["kev_action"] == "notify"
