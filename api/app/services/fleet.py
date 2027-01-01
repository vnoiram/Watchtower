from __future__ import annotations

import hashlib
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.app.config import Settings
from api.app.models import (
    Host,
    HostTask,
    JobType,
    Notification,
    PatchPolicy,
    Severity,
)
from api.app.services.audit import audit
from api.app.services.jobs import enqueue_job
from api.app.services.notifications import notification_targets

logger = logging.getLogger("watchtower.fleet")

HOST_ACTIVE = "active"
HOST_REVOKED = "revoked"
TASK_QUEUED = "queued"
TASK_DISPATCHED = "dispatched"
TASK_SUCCEEDED = "succeeded"
TASK_FAILED = "failed"
TASK_EXPIRED = "expired"
TASK_CANCELLED = "cancelled"
ACTIVE_TASK_STATUSES = (TASK_QUEUED, TASK_DISPATCHED)
INVENTORY_MAX_AGE = timedelta(hours=24)
BREAKER_LOOKBACK = timedelta(hours=24)
# From this many hosts per tick on, one summary replaces the individual alerts.
ALERT_SUMMARY_THRESHOLD = 4
ALERT_SUMMARY_NAMES = 10
NOTIFICATION_KIND_PREFIX = "fleet_"

# Cancellations made by the tower itself: the task never ran, so the host stays eligible.
CANCEL_POLICY_HALTED = "policy halted"
CANCEL_POLICY_DISABLED = "policy disabled"
CANCEL_POLICY_CHANGED = "policy group changed"
CANCEL_POLICY_UPDATED = "policy updated"
CANCEL_HOST_MOVED = "host moved to another group"
SYSTEM_CANCELLATIONS = {
    CANCEL_POLICY_HALTED,
    CANCEL_POLICY_DISABLED,
    CANCEL_POLICY_CHANGED,
    CANCEL_POLICY_UPDATED,
    CANCEL_HOST_MOVED,
}


def aware(value: datetime) -> datetime:
    """SQLite drops the timezone; every stored timestamp is UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime


def _day_start(now: datetime, days_back: int) -> datetime:
    day = aware(now).date() - timedelta(days=days_back)
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def active_window(
    *,
    window_days: Sequence[int],
    start_minute: int,
    duration_minutes: int,
    now: datetime,
    override_started_at: datetime | None = None,
    override_until: datetime | None = None,
) -> Window | None:
    """Half-open [start, end). The weekday is that of the day on which the window starts."""
    now = aware(now)
    if override_started_at and override_until:
        start, end = aware(override_started_at), aware(override_until)
        if start <= now < end:
            return Window(start, end)
    for days_back in (0, 1):
        start = _day_start(now, days_back) + timedelta(minutes=start_minute)
        end = start + timedelta(minutes=duration_minutes)
        if start.weekday() in window_days and start <= now < end:
            return Window(start, end)
    return None


def is_online(host: Host, now: datetime, settings: Settings) -> bool:
    cutoff = aware(now) - timedelta(minutes=settings.fleet_offline_after_minutes)
    return host.last_seen_at is not None and aware(host.last_seen_at) > cutoff


def inventory_fresh(host: Host, now: datetime) -> bool:
    return host.inventory_at is not None and aware(now) - aware(host.inventory_at) <= (
        INVENTORY_MAX_AGE
    )


def has_work(host: Host, policy: PatchPolicy) -> bool:
    updates = host.security_updates if policy.scope == "security" else host.pending_updates
    return bool(
        updates > 0
        or (policy.restart_services and (host.inventory or {}).get("stale_services"))
        or (policy.reboot == "if_required" and host.reboot_required)
    )


def _plain(value: str, limit: int) -> str:
    # Agent-provided text must not be able to mention people or inject chat markup.
    cleaned = " ".join(value.split()).replace("<", "(").replace(">", ")")
    return cleaned.replace("@", "@\u200b")[:limit]


def is_fleet_notification(metadata: dict | None) -> bool:
    return str((metadata or {}).get("notification_kind", "")).startswith(NOTIFICATION_KIND_PREFIX)


def notify(
    db: Session,
    settings: Settings,
    *,
    kind: str,
    severity: Severity,
    subject: str,
    body: str,
    metadata: dict[str, str],
) -> list[Notification]:
    targets = notification_targets(settings)
    if not targets:
        return []
    created = [
        Notification(
            channel=target.channel,
            severity=severity,
            subject=_plain(subject, 300),
            body=_plain(body, 1500),
            status="queued",
            metadata_json={"notification_kind": kind, **metadata},
        )
        for target in targets
    ]
    db.add_all(created)
    db.flush()
    enqueue_job(
        db,
        JobType.notification,
        payload={"notification_ids": [str(notification.id) for notification in created]},
    )
    return created


def finish_task(
    db: Session,
    settings: Settings,
    task: HostTask,
    *,
    status: str,
    now: datetime,
    error: str | None = None,
    result: dict | None = None,
) -> None:
    """Move a task that the caller holds locked into a terminal state."""
    task.status = status
    task.completed_at = now
    task.error = error
    if result is not None:
        task.result = result
    if status != TASK_FAILED:
        return
    host = db.get(Host, task.host_id)
    hostname = host.hostname if host else str(task.host_id)
    notify(
        db,
        settings,
        kind="fleet_task_failed",
        severity=Severity.high,
        subject=f"Host task failed: {task.task_type} on {hostname}",
        body=f"{task.task_type} failed on {hostname}: {error or 'no detail'}",
        metadata={"host_id": str(task.host_id), "task_id": str(task.id)},
    )


def cancel_tasks(
    db: Session,
    *,
    now: datetime,
    reason: str,
    host_id: UUID | None = None,
    policy_id: UUID | None = None,
    statuses: Sequence[str] = (TASK_QUEUED,),
) -> int:
    if host_id is None and policy_id is None:
        raise ValueError("host_id or policy_id is required")
    stmt = select(HostTask).where(HostTask.status.in_(statuses))
    if host_id is not None:
        stmt = stmt.where(HostTask.host_id == host_id)
    if policy_id is not None:
        stmt = stmt.where(HostTask.policy_id == policy_id)
    tasks = db.scalars(stmt.with_for_update().execution_options(populate_existing=True)).all()
    for task in tasks:
        task.status = TASK_CANCELLED
        task.completed_at = now
        task.error = reason
    db.flush()
    return len(tasks)


def expire_tasks(db: Session, now: datetime, settings: Settings) -> None:
    timeout_cutoff = now - timedelta(minutes=settings.fleet_task_timeout_minutes)
    queued = db.scalars(
        select(HostTask)
        .where(HostTask.status == TASK_QUEUED, HostTask.expires_at <= now)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()
    for task in queued:
        finish_task(db, settings, task, status=TASK_EXPIRED, now=now)
        audit(db, "fleet", "system", "host_task.expire", "host_task", str(task.id))
    stuck = db.scalars(
        select(HostTask)
        .where(HostTask.status == TASK_DISPATCHED, HostTask.dispatched_at <= timeout_cutoff)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()
    for task in stuck:
        finish_task(db, settings, task, status=TASK_FAILED, now=now, error="no result")
        audit(db, "fleet", "system", "host_task.timeout", "host_task", str(task.id))


def inventory_stale_conditions(now: datetime, settings: Settings) -> tuple:
    """Hosts that still check in but have not delivered an inventory for too long."""
    online_cutoff = now - timedelta(minutes=settings.fleet_offline_after_minutes)
    return (
        Host.status == HOST_ACTIVE,
        Host.last_seen_at > online_cutoff,
        func.coalesce(Host.inventory_at, Host.created_at) < now - INVENTORY_MAX_AGE,
    )


def _notify_hosts(
    db: Session,
    settings: Settings,
    hosts: Sequence[Host],
    *,
    kind: str,
    subject: str,
    problem: str,
) -> None:
    if len(hosts) < ALERT_SUMMARY_THRESHOLD:
        for host in hosts:
            notify(
                db,
                settings,
                kind=kind,
                severity=Severity.medium,
                subject=f"{subject}: {host.hostname}",
                body=f"{host.hostname} (group {host.host_group}) {problem}.",
                metadata={"host_id": str(host.id)},
            )
        return
    # Names are shortened so that all of them survive the body limit.
    names = ", ".join(host.hostname[:100] for host in hosts[:ALERT_SUMMARY_NAMES])
    rest = len(hosts) - ALERT_SUMMARY_NAMES
    notify(
        db,
        settings,
        kind=kind,
        severity=Severity.medium,
        subject=f"{subject}: {len(hosts)} hosts",
        body=f"{len(hosts)} hosts: each {problem}. {names}"
        + (f" and {rest} more" if rest > 0 else ""),
        metadata={"host_count": str(len(hosts))},
    )


def _hosts_to_alert(db: Session, *conditions) -> Sequence[Host]:
    return db.scalars(
        select(Host)
        .where(*conditions)
        .order_by(Host.hostname, Host.id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()


def alert_offline_hosts(db: Session, now: datetime, settings: Settings) -> None:
    cutoff = now - timedelta(minutes=settings.fleet_offline_after_minutes)
    busy = select(HostTask.host_id).where(HostTask.status == TASK_DISPATCHED)
    hosts = _hosts_to_alert(
        db,
        Host.status == HOST_ACTIVE,
        Host.offline_alerted_at.is_(None),
        func.coalesce(Host.last_seen_at, Host.created_at) <= cutoff,
        Host.id.not_in(busy),
    )
    for host in hosts:
        host.offline_alerted_at = now
    _notify_hosts(
        db,
        settings,
        hosts,
        kind="fleet_host_offline",
        subject="Host offline",
        problem=(
            f"has not checked in for more than {settings.fleet_offline_after_minutes} minutes"
        ),
    )


def alert_stale_inventories(db: Session, now: datetime, settings: Settings) -> None:
    hosts = _hosts_to_alert(
        db, *inventory_stale_conditions(now, settings), Host.inventory_alerted_at.is_(None)
    )
    for host in hosts:
        host.inventory_alerted_at = now
    _notify_hosts(
        db,
        settings,
        hosts,
        kind="fleet_inventory_stale",
        subject="Host inventory is stale",
        problem="has sent no inventory for more than 24 hours and is not being patched",
    )


def _halt_if_tripped(db: Session, settings: Settings, policy: PatchPolicy, now: datetime) -> bool:
    # Independent of windows: a host that never returns from a reboot times out long after the
    # window it was patched in, possibly after the next one has started.
    since = now - BREAKER_LOOKBACK
    if policy.resumed_at:
        since = max(since, aware(policy.resumed_at))
    failures = db.scalar(
        select(func.count())
        .select_from(HostTask)
        .where(
            HostTask.policy_id == policy.id,
            HostTask.status == TASK_FAILED,
            HostTask.completed_at > since,
        )
    )
    if failures < policy.max_failures:
        return False
    policy.halted_at = now
    policy.halt_reason = f"{failures} failed task(s) reached the limit of {policy.max_failures}"
    cancel_tasks(db, now=now, reason=CANCEL_POLICY_HALTED, policy_id=policy.id)
    audit(db, "fleet", "system", "patch_policy.halt", "patch_policy", str(policy.id))
    notify(
        db,
        settings,
        kind="fleet_policy_halted",
        severity=Severity.critical,
        subject=f"Patch policy halted: {policy.name}",
        body=f"Policy {policy.name} (group {policy.host_group}) halted: {policy.halt_reason}.",
        metadata={"policy_id": str(policy.id)},
    )
    return True


def _gate_open(
    host: Host,
    *,
    policy: PatchPolicy,
    window_tasks: list[HostTask],
    busy: set[UUID],
    now: datetime,
    settings: Settings,
) -> bool:
    """Whether this host allows higher rings to be patched."""
    if not is_online(host, now, settings) or host.id in busy:
        return False
    if window_tasks and window_tasks[-1].status in (TASK_FAILED, TASK_EXPIRED):
        return False
    succeeded = [
        aware(task.completed_at)
        for task in window_tasks
        if task.status == TASK_SUCCEEDED and task.completed_at
    ]
    if succeeded:
        return max(succeeded) + timedelta(minutes=policy.soak_minutes) <= now
    # Without a recent inventory "nothing to do" cannot be established.
    return inventory_fresh(host, now) and not has_work(host, policy)


def plan_policy(db: Session, policy_id: UUID, now: datetime, settings: Settings) -> int:
    policy = db.scalar(
        select(PatchPolicy)
        .where(
            PatchPolicy.id == policy_id,
            PatchPolicy.enabled.is_(True),
            PatchPolicy.halted_at.is_(None),
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if policy is None or _halt_if_tripped(db, settings, policy, now):
        return 0
    window = active_window(
        window_days=policy.window_days,
        start_minute=policy.window_start_minute,
        duration_minutes=policy.window_duration_minutes,
        now=now,
        override_started_at=policy.override_started_at,
        override_until=policy.override_until,
    )
    if window is None:
        return 0

    hosts = db.scalars(
        select(Host)
        .where(Host.host_group == policy.host_group, Host.status == HOST_ACTIVE)
        .order_by(Host.ring, Host.hostname, Host.id)
        .execution_options(populate_existing=True)
    ).all()
    if not hosts:
        return 0
    host_ids = [host.id for host in hosts]
    busy = set(
        db.scalars(
            select(HostTask.host_id).where(
                HostTask.host_id.in_(host_ids), HostTask.status.in_(ACTIVE_TASK_STATUSES)
            )
        )
    )
    window_tasks: dict[UUID, list[HostTask]] = {}
    for task in db.scalars(
        select(HostTask)
        .where(HostTask.policy_id == policy.id, HostTask.created_at >= window.start)
        .order_by(HostTask.created_at, HostTask.id)
        .execution_options(populate_existing=True)
    ):
        if task.status == TASK_CANCELLED and task.error in SYSTEM_CANCELLATIONS:
            continue
        window_tasks.setdefault(task.host_id, []).append(task)

    highest_open_ring = min(
        (
            host.ring
            for host in hosts
            if not _gate_open(
                host,
                policy=policy,
                window_tasks=window_tasks.get(host.id, []),
                busy=busy,
                now=now,
                settings=settings,
            )
        ),
        default=None,
    )
    active_count = len(busy)
    created = 0
    for host in hosts:
        if active_count >= policy.max_concurrent:
            break
        if highest_open_ring is not None and host.ring > highest_open_ring:
            break
        if (
            host.id in busy
            or host.id in window_tasks
            or not is_online(host, now, settings)
            or not inventory_fresh(host, now)
            or not has_work(host, policy)
        ):
            continue
        if _create_policy_task(db, policy, host.id, window, now):
            active_count += 1
            created += 1
    return created


def _create_policy_task(
    db: Session, policy: PatchPolicy, host_id: UUID, window: Window, now: datetime
) -> bool:
    try:
        with db.begin_nested():
            host = db.scalar(
                select(Host)
                .where(
                    Host.id == host_id,
                    Host.status == HOST_ACTIVE,
                    Host.host_group == policy.host_group,
                )
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
            if host is None:
                return False
            task = HostTask(
                host_id=host.id,
                policy_id=policy.id,
                task_type="apply_patches",
                parameters={
                    "scope": policy.scope,
                    "restart_services": policy.restart_services,
                    "reboot": policy.reboot,
                },
                expires_at=window.end,
                created_by="fleet",
                created_at=now,
            )
            db.add(task)
            db.flush()
            audit(
                db,
                "fleet",
                "system",
                "host_task.create",
                "host_task",
                str(task.id),
                host_id=str(host.id),
                policy_id=str(policy.id),
            )
    except IntegrityError:
        # Someone else gave this host an active task in the meantime.
        return False
    return True


def run_tick(db: Session, now: datetime, settings: Settings) -> None:
    """One fleet cycle. Each step commits on its own so that one failure does not stop others."""
    now = aware(now)
    for step in (expire_tasks, alert_offline_hosts, alert_stale_inventories):
        try:
            step(db, now, settings)
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("fleet step failed: %s", step.__name__)
    if not settings.fleet_actions_enabled:
        return
    policy_ids = db.scalars(
        select(PatchPolicy.id)
        .where(PatchPolicy.enabled.is_(True), PatchPolicy.halted_at.is_(None))
        .order_by(PatchPolicy.name)
    ).all()
    db.commit()
    for policy_id in policy_ids:
        try:
            plan_policy(db, policy_id, now, settings)
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("fleet planning failed for policy %s", policy_id)
