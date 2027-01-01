from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.app.config import Settings
from api.app.database import Base
from api.app.models import AuditLog, Host, HostTask, Job, JobType, Notification, PatchPolicy
from api.app.services import fleet
from worker.fleet import run_forever

UTC = timezone.utc
# Monday 02:00 UTC, the start of the policy window.
START = datetime(2026, 3, 2, 2, tzinfo=UTC)
TIMEOUT = Settings(_env_file=None).fleet_task_timeout_minutes


def minutes(value):
    return START + timedelta(minutes=value)


def make_settings(**overrides):
    values = {"fleet_actions_enabled": True, "slack_webhook_url": "https://hooks.example.com/x"}
    return Settings(_env_file=None, **{**values, **overrides})


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)() as session:
        yield session
    engine.dispose()


def add_host(db, name, ring=0, seen=START, **overrides):
    values = {
        "machine_id": name,
        "hostname": name,
        "host_group": "web",
        "ring": ring,
        "credential_hash": fleet.hash_secret(name),
        "last_seen_at": seen,
        "inventory_at": seen,
        "pending_updates": 2,
        "security_updates": 1,
        "inventory": {},
        "created_at": START - timedelta(days=1),
    }
    host = Host(**{**values, **overrides})
    db.add(host)
    db.commit()
    return host


def add_policy(db, **overrides):
    values = {
        "name": "web",
        "host_group": "web",
        "enabled": True,
        "window_days": [0],
        "window_start_minute": 120,
        "window_duration_minutes": 180,
        "max_concurrent": 10,
        "soak_minutes": 30,
    }
    policy = PatchPolicy(**{**values, **overrides})
    db.add(policy)
    db.commit()
    return policy


def tick(db, now, settings=None, online=()):
    for host in online:
        host.last_seen_at = now
    db.commit()
    fleet.run_tick(db, now, settings or make_settings())
    db.expire_all()


def tasks(db, host=None):
    stmt = select(HostTask).order_by(HostTask.created_at, HostTask.id)
    if host:
        stmt = stmt.where(HostTask.host_id == host.id)
    return list(db.scalars(stmt))


def planned(db):
    names = {host.id: host.hostname for host in db.scalars(select(Host))}
    return sorted(names[task.host_id] for task in tasks(db))


def finish(db, host, status, now):
    task = tasks(db, host)[-1]
    task.status = status
    task.dispatched_at = task.dispatched_at or now
    task.completed_at = now
    db.commit()


def test_creates_task_with_policy_parameters_and_window_end(db):
    host = add_host(db, "a")
    add_policy(db, scope="all", reboot="if_required", restart_services=False)
    tick(db, minutes(1), online=[host])
    (task,) = tasks(db)
    assert task.parameters == {"scope": "all", "restart_services": False, "reboot": "if_required"}
    assert fleet.aware(task.expires_at) == minutes(180)
    assert task.task_type == "apply_patches"
    assert db.scalar(select(AuditLog.actor).where(AuditLog.action == "host_task.create")) == "fleet"


@pytest.mark.parametrize(
    "now,settings",
    [
        (minutes(-1), make_settings()),
        (minutes(180), make_settings()),
        (minutes(1), make_settings(fleet_actions_enabled=False)),
    ],
)
def test_no_tasks_outside_window_or_when_actions_disabled(db, now, settings):
    host = add_host(db, "a")
    add_policy(db)
    tick(db, now, settings, online=[host])
    assert tasks(db) == []


def test_disabled_or_halted_policy_is_ignored(db):
    host = add_host(db, "a")
    policy = add_policy(db, enabled=False)
    tick(db, minutes(1), online=[host])
    policy.enabled, policy.halted_at = True, START
    tick(db, minutes(1), online=[host])
    assert tasks(db) == []


@pytest.mark.parametrize(
    "host_values,policy_values,expected",
    [
        ({"security_updates": 0}, {}, 0),
        ({"security_updates": 0}, {"scope": "all"}, 1),
        ({"security_updates": 0, "inventory": {"stale_services": ["x.service"]}}, {}, 1),
        (
            {"security_updates": 0, "inventory": {"stale_services": ["x.service"]}},
            {"restart_services": False},
            0,
        ),
        ({"security_updates": 0, "reboot_required": True}, {}, 0),
        ({"security_updates": 0, "reboot_required": True}, {"reboot": "if_required"}, 1),
        ({"inventory_at": START - timedelta(hours=25)}, {}, 0),
        ({"inventory_at": None}, {}, 0),
        ({"status": "revoked"}, {}, 0),
        ({"host_group": "db"}, {}, 0),
    ],
)
def test_candidate_conditions(db, host_values, policy_values, expected):
    host = add_host(db, "a", **host_values)
    add_policy(db, **policy_values)
    tick(db, minutes(1), online=[host])
    assert len(tasks(db)) == expected


def test_offline_host_is_not_a_candidate(db):
    add_host(db, "a", seen=START - timedelta(hours=1))
    add_policy(db)
    tick(db, minutes(1))
    assert tasks(db) == []


def test_once_per_window_and_again_next_window(db):
    host = add_host(db, "a")
    add_policy(db)
    tick(db, minutes(1), online=[host])
    finish(db, host, "succeeded", minutes(5))
    tick(db, minutes(60), online=[host])
    assert len(tasks(db)) == 1
    next_week = minutes(7 * 24 * 60 + 1)
    host.inventory_at = next_week
    tick(db, next_week, online=[host])
    assert len(tasks(db)) == 2


def test_ring_waits_for_soak(db):
    canary, second = add_host(db, "canary"), add_host(db, "second", ring=1)
    add_policy(db)
    both = [canary, second]
    tick(db, minutes(1), online=both)
    assert planned(db) == ["canary"]
    tick(db, minutes(2), online=both)
    assert planned(db) == ["canary"]
    finish(db, canary, "succeeded", minutes(10))
    tick(db, minutes(39), online=both)
    assert planned(db) == ["canary"]
    tick(db, minutes(40), online=both)
    assert planned(db) == ["canary", "second"]


def test_ring_without_work_on_canary_proceeds(db):
    canary = add_host(db, "canary", security_updates=0)
    second = add_host(db, "second", ring=1)
    add_policy(db)
    tick(db, minutes(1), online=[canary, second])
    assert planned(db) == ["second"]


@pytest.mark.parametrize(
    "canary_values",
    [
        {"seen": START - timedelta(hours=1)},
        {"inventory_at": None, "security_updates": 0},
    ],
)
def test_unobservable_canary_blocks_higher_rings(db, canary_values):
    add_host(db, "canary", **canary_values)
    second = add_host(db, "second", ring=1)
    add_policy(db)
    tick(db, minutes(1), online=[second])
    assert "second" not in planned(db)


def test_manual_task_on_canary_blocks_higher_rings(db):
    canary, second = add_host(db, "canary"), add_host(db, "second", ring=1)
    add_policy(db)
    db.add(
        HostTask(
            host_id=canary.id,
            task_type="reboot",
            expires_at=minutes(60),
            created_by="admin",
            created_at=START,
        )
    )
    tick(db, minutes(1), online=[canary, second])
    assert len(tasks(db)) == 1


def test_failed_canary_blocks_even_without_tripping_breaker(db):
    canary, second = add_host(db, "canary"), add_host(db, "second", ring=1)
    add_policy(db, max_failures=5)
    tick(db, minutes(1), online=[canary, second])
    finish(db, canary, "failed", minutes(2))
    canary.security_updates = 0
    tick(db, minutes(100), online=[canary, second])
    assert planned(db) == ["canary"]


def test_max_concurrent_counts_all_active_tasks_in_group(db):
    hosts = [add_host(db, name) for name in ("c", "a", "b", "d")]
    add_policy(db, max_concurrent=2)
    tick(db, minutes(1), online=hosts)
    assert planned(db) == ["a", "b"]
    tick(db, minutes(2), online=hosts)
    assert planned(db) == ["a", "b"]
    finish(db, hosts[1], "succeeded", minutes(3))
    tick(db, minutes(4), online=hosts)
    assert planned(db) == ["a", "b", "c"]


def test_active_task_unique_index(db):
    host = add_host(db, "a")
    for status in ("succeeded", "failed", "queued"):
        db.add(
            HostTask(
                host_id=host.id,
                task_type="reboot",
                status=status,
                expires_at=START,
                created_by="x",
            )
        )
    db.commit()
    db.add(
        HostTask(
            host_id=host.id,
            task_type="reboot",
            status="dispatched",
            expires_at=START,
            created_by="x",
        )
    )
    with pytest.raises(fleet.IntegrityError):
        db.commit()


def test_planner_savepoint_survives_conflicting_task(db):
    first, second = add_host(db, "a"), add_host(db, "b")
    policy = add_policy(db)
    db.add(HostTask(host_id=first.id, task_type="reboot", expires_at=START, created_by="x"))
    db.commit()
    window = fleet.Window(START, minutes(180))

    def create(host):
        return fleet._create_policy_task(db, policy, host.id, "apply_patches", {}, window, START)

    assert create(first) is False
    assert create(second) is True
    db.commit()
    assert len(tasks(db)) == 2


def test_breaker_halts_cancels_queued_and_resume(db):
    hosts = [add_host(db, name) for name in ("a", "b", "c")]
    policy = add_policy(db, max_concurrent=2)
    tick(db, minutes(1), online=hosts)
    finish(db, hosts[0], "failed", minutes(5))
    tick(db, minutes(6), online=hosts)
    assert policy.halted_at is not None and "limit of 1" in policy.halt_reason
    assert [task.status for task in tasks(db, hosts[1])] == ["cancelled"]
    assert tasks(db, hosts[2]) == []
    kinds = [n.metadata_json["notification_kind"] for n in db.scalars(select(Notification))]
    assert kinds == ["fleet_policy_halted"]

    policy.halted_at, policy.resumed_at = None, minutes(10)
    tick(db, minutes(11), online=hosts)
    assert policy.halted_at is None
    # The host whose task was cancelled by the halt never ran, so it is picked up again.
    assert [task.status for task in tasks(db, hosts[1])] == ["cancelled", "queued"]
    assert tasks(db, hosts[2])[-1].status == "queued"
    assert len(tasks(db, hosts[0])) == 1


def test_breaker_threshold(db):
    hosts = [add_host(db, name) for name in ("a", "b", "c")]
    policy = add_policy(db, max_failures=2)
    tick(db, minutes(1), online=hosts)
    finish(db, hosts[0], "failed", minutes(2))
    tick(db, minutes(3), online=hosts)
    assert policy.halted_at is None
    finish(db, hosts[1], "failed", minutes(4))
    tick(db, minutes(5), online=hosts)
    assert policy.halted_at is not None


def test_timeout_after_window_closed_still_halts(db):
    host = add_host(db, "a")
    policy = add_policy(db)
    tick(db, minutes(170), online=[host])
    task = tasks(db)[0]
    task.status, task.dispatched_at = "dispatched", minutes(171)
    tick(db, minutes(171 + TIMEOUT - 1), online=[host])
    assert tasks(db)[0].status == "dispatched"
    tick(db, minutes(171 + TIMEOUT))
    assert (tasks(db)[0].status, tasks(db)[0].error) == ("failed", "no result")
    assert policy.halted_at is not None


def test_override_runs_outside_window(db):
    host = add_host(db, "a")
    add_policy(db, override_started_at=minutes(600), override_until=minutes(780))
    tick(db, minutes(601), online=[host])
    assert fleet.aware(tasks(db)[0].expires_at) == minutes(780)


def test_queued_tasks_expire(db):
    host = add_host(db, "a")
    add_policy(db)
    tick(db, minutes(1), online=[host])
    tick(db, minutes(179), online=[host])
    assert tasks(db)[0].status == "queued"
    tick(db, minutes(180), online=[host])
    assert tasks(db)[0].status == "expired"


def test_offline_alert_once_and_not_while_patching(db):
    idle = add_host(db, "idle")
    busy = add_host(db, "busy")
    db.add(
        HostTask(
            host_id=busy.id,
            task_type="reboot",
            status="dispatched",
            expires_at=minutes(300),
            dispatched_at=START,
            created_by="x",
        )
    )
    tick(db, minutes(19))
    assert list(db.scalars(select(Notification))) == []
    tick(db, minutes(21))
    tick(db, minutes(22))
    (notification,) = db.scalars(select(Notification))
    assert notification.metadata_json == {
        "notification_kind": "fleet_host_offline",
        "host_id": str(idle.id),
    }
    (job,) = db.scalars(select(Job))
    assert job.job_type == JobType.notification
    assert job.payload == {"notification_ids": [str(notification.id)]}


def test_no_notification_without_targets(db):
    add_host(db, "a")
    tick(db, minutes(30), make_settings(slack_webhook_url=None, discord_webhook_url=None))
    assert list(db.scalars(select(Notification))) == []
    assert list(db.scalars(select(Job))) == []
    assert db.scalars(select(Host)).one().offline_alerted_at is not None


def test_notification_text_cannot_mention_or_inject(db):
    add_host(db, "a", hostname="<!channel> @everyone\nx")
    tick(db, minutes(30))
    subject = db.scalars(select(Notification)).one().subject
    assert "<" not in subject and "@everyone" not in subject and "\n" not in subject


def test_one_failing_policy_does_not_stop_others(db, monkeypatch):
    host = add_host(db, "a")
    add_policy(db, name="a-broken", host_group="broken")
    add_policy(db)
    original = fleet.plan_policy
    calls = []

    def flaky(session, policy_id, now, settings):
        calls.append(policy_id)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return original(session, policy_id, now, settings)

    monkeypatch.setattr(fleet, "plan_policy", flaky)
    tick(db, minutes(1), online=[host])
    assert len(calls) == 2 and len(tasks(db)) == 1


def test_worker_loop_keeps_running_after_errors():
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise SystemExit

    def broken(_):
        raise RuntimeError("boom")

    with pytest.raises(SystemExit):
        run_forever(make_settings(), run_once_func=broken, sleep_func=sleep)
    assert sleeps == [60, 60]


def test_breaker_counts_a_timeout_that_lands_in_the_next_window(db):
    host = add_host(db, "a")
    policy = add_policy(db, window_days=[0, 1], window_duration_minutes=1440)
    tick(db, minutes(1430), online=[host])
    task = tasks(db)[0]
    task.status, task.dispatched_at = "dispatched", minutes(1431)
    tick(db, minutes(1431 + TIMEOUT), online=[host])
    assert tasks(db)[0].status == "failed"
    assert policy.halted_at is not None


@pytest.mark.parametrize("age,halted", [(24 * 60 - 1, True), (24 * 60, False)])
def test_breaker_looks_back_exactly_24_hours(db, age, halted):
    host = add_host(db, "a")
    policy = add_policy(db)
    tick(db, minutes(1), online=[host])
    finish(db, host, "failed", minutes(5))
    tick(db, minutes(5 + age))
    assert (policy.halted_at is not None) is halted


def test_resume_is_not_undone_by_old_failures(db):
    host = add_host(db, "a")
    policy = add_policy(db)
    tick(db, minutes(1), online=[host])
    finish(db, host, "failed", minutes(5))
    tick(db, minutes(6), online=[host])
    assert policy.halted_at is not None
    policy.halted_at, policy.resumed_at = None, minutes(7)
    tick(db, minutes(8), online=[host])
    assert policy.halted_at is None


def notifications_of(db, kind):
    return [
        n for n in db.scalars(select(Notification)) if n.metadata_json["notification_kind"] == kind
    ]


def test_up_to_three_offline_hosts_are_reported_individually(db):
    for name in ("a", "b", "c"):
        add_host(db, name)
    tick(db, minutes(30))
    assert len(notifications_of(db, "fleet_host_offline")) == 3


def test_four_offline_hosts_are_summarised(db):
    for name in ("a", "b", "c", "d"):
        add_host(db, name)
    tick(db, minutes(30))
    assert len(notifications_of(db, "fleet_host_offline")) == 1


def test_offline_summary_names_the_first_ten_hosts(db):
    for index in range(12):
        add_host(db, f"host-{index:02d}")
    tick(db, minutes(30))
    tick(db, minutes(31))
    (notification,) = notifications_of(db, "fleet_host_offline")
    assert "12" in notification.subject
    assert all(f"host-{index:02d}" in notification.body for index in range(10))
    assert "host-10" not in notification.body and "host-11" not in notification.body
    assert all(host.offline_alerted_at for host in db.scalars(select(Host)))


def test_stale_inventory_alerts_once_after_24_hours(db):
    host = add_host(db, "a")
    tick(db, minutes(24 * 60), online=[host])
    assert notifications_of(db, "fleet_inventory_stale") == []
    tick(db, minutes(24 * 60 + 1), online=[host])
    tick(db, minutes(24 * 60 + 2), online=[host])
    (notification,) = notifications_of(db, "fleet_inventory_stale")
    assert notification.metadata_json["host_id"] == str(host.id)
    assert host.inventory_alerted_at is not None


def test_never_reported_inventory_counts_from_enrollment(db):
    old = add_host(db, "old", inventory_at=None)
    new = add_host(db, "new", inventory_at=None, created_at=START)
    tick(db, minutes(1), online=[old, new])
    (notification,) = notifications_of(db, "fleet_inventory_stale")
    assert notification.metadata_json["host_id"] == str(old.id)


def test_offline_or_revoked_hosts_get_no_inventory_alert(db):
    add_host(db, "gone")
    add_host(db, "revoked", status="revoked")
    tick(db, minutes(48 * 60))
    assert notifications_of(db, "fleet_inventory_stale") == []


def test_many_stale_inventories_are_summarised(db):
    hosts = [add_host(db, name) for name in ("a", "b", "c", "d")]
    tick(db, minutes(25 * 60), online=hosts)
    (notification,) = notifications_of(db, "fleet_inventory_stale")
    assert "4" in notification.subject and "d" in notification.body


def test_default_timeout_outlasts_an_agent_run():
    root = Path(__file__).resolve().parents[1]
    unit = (root / "agent/systemd/watchtower-agent.service").read_text()
    assert "TimeoutStartSec=3h" in unit
    # Cut off after three hours, the agent reports at its next five-minute check-in.
    assert TIMEOUT > 180 + 5
