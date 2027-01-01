from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.app.config import Settings
from api.app.models import (
    AgentRelease,
    Host,
    HostExposure,
    HostTask,
    JobType,
    KevEntry,
    Notification,
    OperatorGrant,
    PatchPolicy,
    Severity,
)
from api.app.services import exposure
from api.app.services.audit import audit
from api.app.services.jobs import enqueue_job
from api.app.services.notifications import notification_targets

logger = logging.getLogger("watchtower.fleet")

HOST_ACTIVE = "active"
HOST_REVOKED = "revoked"
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")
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
EXPOSURE_BATCH = 50
EXPOSURE_ALERT_CVES = 10
KEV_APPLY = "apply"
GRANT_EXPIRY_WARNING = timedelta(days=14)
# An exposure that patching cannot clear must not open one window after another.
URGENT_INTERVAL = timedelta(hours=24)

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


def parse_version(text: str | None) -> tuple[int, ...] | None:
    match = VERSION_RE.fullmatch(text or "")
    return tuple(int(part) for part in match.groups()) if match else None


def latest_release(db: Session):
    """Version, payload and signature of the highest release, without loading any file."""
    rows = db.execute(
        select(AgentRelease.version, AgentRelease.payload, AgentRelease.signature)
    ).all()
    return max(rows, key=lambda row: parse_version(row.version), default=None)


def wants_update(host: Host, latest: tuple[int, ...] | None, window_tasks: list[HostTask]) -> bool:
    """Whether an update to release `latest` is still to be attempted in this window."""
    if not latest or not host.self_update:
        return False
    current = parse_version(host.agent_version)
    return (
        current is not None
        and current < latest
        and not any(task.task_type == "update_agent" for task in window_tasks)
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


def latest_grant(db: Session, host_group: str) -> OperatorGrant | None:
    """Even when expired: the host then says why it refuses the task."""
    return db.scalar(
        select(OperatorGrant)
        .where(OperatorGrant.host_group == host_group)
        .order_by(OperatorGrant.issued_at.desc())
        .limit(1)
    )


def alert_expiring_grants(db: Session, now: datetime, settings: Settings) -> None:
    newest = (
        select(OperatorGrant.host_group, func.max(OperatorGrant.issued_at).label("issued_at"))
        .group_by(OperatorGrant.host_group)
        .subquery()
    )
    in_use = select(Host.grant_group).where(
        Host.status == HOST_ACTIVE, Host.grant_group.is_not(None)
    )
    grants = db.scalars(
        select(OperatorGrant)
        .join(
            newest,
            and_(
                newest.c.host_group == OperatorGrant.host_group,
                newest.c.issued_at == OperatorGrant.issued_at,
            ),
        )
        .where(
            OperatorGrant.expiry_alerted_at.is_(None),
            OperatorGrant.expires_at <= now + GRANT_EXPIRY_WARNING,
            OperatorGrant.host_group.in_(in_use),
        )
        .with_for_update(skip_locked=True, of=OperatorGrant)
        .execution_options(populate_existing=True)
    ).all()
    for grant in grants:
        grant.expiry_alerted_at = now
        expires = aware(grant.expires_at)
        state = "has expired" if expires <= now else "expires soon"
        notify(
            db,
            settings,
            kind="fleet_grant_expiry",
            severity=Severity.medium,
            subject=f"Operator grant {state}: {grant.host_group}",
            body=f"The operator grant for group {grant.host_group} {state} "
            f"({expires:%Y-%m-%d %H:%M} UTC). Hosts that require one will refuse tasks; "
            "sign and upload a new grant.",
            metadata={"grant_id": str(grant.id)},
        )


def refresh_exposures(db: Session, now: datetime, settings: Settings) -> None:
    """Recompute hosts whose inventory or advisory data is newer than their exposures."""
    changed = exposure.data_changed_at(db)
    changed = aware(changed) if changed else None
    outdated = [Host.exposures_at.is_(None), Host.inventory_at > Host.exposures_at]
    if changed:
        outdated.append(Host.exposures_at < changed)
    host_ids = db.scalars(
        select(Host.id)
        .where(Host.status == HOST_ACTIVE, Host.inventory_at.is_not(None), or_(*outdated))
        .order_by(Host.exposures_at.asc().nulls_first(), Host.id)
        .limit(EXPOSURE_BATCH)
    ).all()
    kev = exposure.kev_ids(db) if host_ids else set()
    db.commit()
    for host_id in host_ids:
        watermark = None
        try:
            host = db.scalar(
                select(Host)
                .where(Host.id == host_id, Host.status == HOST_ACTIVE)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
            if host is None or host.inventory_at is None:
                db.commit()
                continue
            inventory_at = aware(host.inventory_at)
            watermark = max(inventory_at, changed or inventory_at)
            exposure.refresh_host(db, host, now, kev)
            host.exposures_at = watermark
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("exposure check failed for host %s", host_id)
            if watermark:
                # Retried when something changes, so that it cannot crowd out other hosts.
                db.execute(update(Host).where(Host.id == host_id).values(exposures_at=watermark))
                db.commit()


def alert_exposures(db: Session, now: datetime, settings: Settings) -> None:
    rows = db.execute(
        select(HostExposure, Host, KevEntry.ransomware)
        .join(Host, Host.id == HostExposure.host_id)
        .join(KevEntry, KevEntry.cve == HostExposure.cve)
        .where(HostExposure.notified_at.is_(None), Host.status == HOST_ACTIVE)
        .order_by(Host.hostname, Host.id, HostExposure.cve)
        .with_for_update(skip_locked=True, of=HostExposure)
        .execution_options(populate_existing=True)
    ).all()
    if not rows:
        return
    by_host: dict[UUID, list] = {}
    for row in rows:
        row[0].notified_at = now
        by_host.setdefault(row[1].id, []).append(row)

    def describe(found: list) -> str:
        # The ransomware warning comes first: the end of a long body is cut off.
        warning = "Ransomware campaigns use some of them. " if any(r[2] for r in found) else ""
        cves = sorted({f"{r[0].cve} ({r[0].package[:60]})" for r in found})
        rest = len(cves) - EXPOSURE_ALERT_CVES
        more = f" and {rest} more" if rest > 0 else ""
        return warning + ", ".join(cves[:EXPOSURE_ALERT_CVES]) + more

    def send(subject: str, body: str, metadata: dict[str, str]) -> None:
        notify(
            db,
            settings,
            kind="fleet_kev_exposure",
            severity=Severity.critical,
            subject=subject,
            body=body,
            metadata=metadata,
        )

    if len(by_host) < ALERT_SUMMARY_THRESHOLD:
        for host_id, found in by_host.items():
            host = found[0][1]
            send(
                f"Exploited vulnerability unpatched: {host.hostname}",
                f"{host.hostname} (group {host.host_group}) has pending updates for actively "
                f"exploited vulnerabilities. {describe(found)}",
                {"host_id": str(host_id)},
            )
        return
    names = ", ".join(
        found[0][1].hostname[:60] for found in list(by_host.values())[:ALERT_SUMMARY_NAMES]
    )
    rest = len(by_host) - ALERT_SUMMARY_NAMES
    send(
        f"Exploited vulnerabilities unpatched: {len(by_host)} hosts",
        f"{len(by_host)} hosts have pending updates for actively exploited vulnerabilities: "
        f"{names}{f' and {rest} more' if rest > 0 else ''}. {describe(list(rows))}",
        {"host_count": str(len(by_host))},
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
    policy.urgent_until = None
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
    urgent: bool,
    settled: set[UUID],
    latest: tuple[int, ...] | None,
) -> bool:
    """Whether this host allows higher rings to be patched."""
    if not is_online(host, now, settings) or host.id in busy:
        return False
    if any(task.status in (TASK_FAILED, TASK_EXPIRED) for task in window_tasks):
        return False
    if wants_update(host, latest, window_tasks):
        return False
    succeeded = [
        task for task in window_tasks if task.status == TASK_SUCCEEDED and task.completed_at
    ]
    soaked = not succeeded or (
        max(aware(task.completed_at) for task in succeeded) + timedelta(minutes=policy.soak_minutes)
        <= now
    )
    if any(task.task_type == "apply_patches" for task in succeeded):
        return soaked
    # Without a recent inventory "nothing to do" cannot be established.
    if not inventory_fresh(host, now):
        return False
    if urgent:
        done = exposures_current(host) and (host.kev_count == 0 or host.id in settled)
    else:
        done = not has_work(host, policy)
    # An agent update alone does not show that the host is fine with the patches.
    return done and soaked


def exposures_current(host: Host) -> bool:
    return host.exposures_at is not None and aware(host.exposures_at) >= aware(host.inventory_at)


def _urgent_hosts(
    db: Session, settings: Settings, policy: PatchPolicy, now: datetime
) -> tuple[set[UUID], set[UUID]]:
    """Hosts for urgent patching to target, and exposed hosts on which it has nothing left to do.

    Only columns are read: this runs on every tick, and inventories are large.
    """
    exposed = (
        Host.host_group == policy.host_group,
        Host.status == HOST_ACTIVE,
        Host.kev_count > 0,
    )
    rows = db.execute(
        select(
            Host.id,
            Host.last_seen_at,
            Host.inventory_at,
            Host.exposures_at,
            Host.reboot_required,
        ).where(*exposed)
    ).all()
    if not rows:
        return set(), set()
    settled = _patched_since_newest_exposure(db, policy, [row.id for row in rows])
    # A pending reboot may be all that keeps the fix from taking effect.
    settled -= {row.id for row in rows if row.reboot_required}
    targets = {
        row.id
        for row in rows
        if row.id not in settled
        and is_online(row, now, settings)
        and inventory_fresh(row, now)
        and exposures_current(row)
    }
    return targets, settled


def _patched_since_newest_exposure(
    db: Session, policy: PatchPolicy, host_ids: list[UUID]
) -> set[UUID]:
    """Hosts where patching succeeded and could not clear what is still exposed."""
    newest = (
        select(HostExposure.host_id, func.max(HostExposure.first_seen_at).label("seen"))
        .where(HostExposure.host_id.in_(host_ids))
        .group_by(HostExposure.host_id)
        .subquery()
    )
    runs = db.execute(
        select(HostTask.host_id, HostTask.parameters)
        .join(newest, newest.c.host_id == HostTask.host_id)
        .where(
            HostTask.task_type == "apply_patches",
            HostTask.status == TASK_SUCCEEDED,
            HostTask.completed_at >= newest.c.seen,
        )
    )
    # A security-only run says nothing about what a policy that installs everything can clear.
    return {
        host_id
        for host_id, parameters in runs
        if policy.scope == "security" or parameters.get("scope") == "all"
    }


def _urgent_window(
    db: Session, settings: Settings, policy: PatchPolicy, exposed: int, now: datetime
) -> Window | None:
    """The open urgent window, opening one if the last one started long enough ago."""
    if policy.urgent_started_at:
        started = aware(policy.urgent_started_at)
        if policy.urgent_until and started <= now < aware(policy.urgent_until):
            return Window(started, aware(policy.urgent_until))
        if now - started < URGENT_INTERVAL:
            return None
    window = Window(now, now + timedelta(minutes=policy.window_duration_minutes))
    policy.urgent_started_at, policy.urgent_until = window.start, window.end
    audit(db, "fleet", "system", "patch_policy.urgent", "patch_policy", str(policy.id))
    notify(
        db,
        settings,
        kind="fleet_policy_urgent",
        severity=Severity.high,
        subject=f"Urgent patching started: {policy.name}",
        body=f"Policy {policy.name} (group {policy.host_group}) opened a window of "
        f"{policy.window_duration_minutes} minutes: {exposed} host(s) have pending updates "
        "for actively exploited vulnerabilities.",
        metadata={"policy_id": str(policy.id)},
    )
    return window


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
    # Run-now and regular windows come first: they cover every host with work.
    urgent = window is None
    targets: set[UUID] = set()
    settled: set[UUID] = set()
    if urgent:
        if policy.kev_action != KEV_APPLY:
            return 0
        targets, settled = _urgent_hosts(db, settings, policy, now)
        if not targets:
            return 0
        window = _urgent_window(db, settings, policy, len(targets), now)
    if window is None:
        return 0
    hosts = db.scalars(
        select(Host)
        .where(Host.host_group == policy.host_group, Host.status == HOST_ACTIVE)
        .order_by(Host.ring, Host.hostname, Host.id)
        .execution_options(populate_existing=True)
    ).all()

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

    # Agent updates wait for a regular or run-now window.
    release = latest_release(db) if policy.update_agent and not urgent else None
    latest = parse_version(release.version) if release else None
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
                urgent=urgent,
                settled=settled,
                latest=latest,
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
        if host.id in busy or not is_online(host, now, settings) or not inventory_fresh(host, now):
            continue
        done = window_tasks.get(host.id, [])
        if wants_update(host, latest, done):
            task_type, parameters = "update_agent", {}
        elif any(task.task_type == "apply_patches" for task in done) or not (
            host.id in targets if urgent else has_work(host, policy)
        ):
            continue
        else:
            task_type = "apply_patches"
            parameters = {
                "scope": policy.scope,
                "restart_services": policy.restart_services,
                "reboot": policy.reboot,
            }
        if _create_policy_task(db, policy, host.id, task_type, parameters, window, now):
            active_count += 1
            created += 1
    return created


def _create_policy_task(
    db: Session,
    policy: PatchPolicy,
    host_id: UUID,
    task_type: str,
    parameters: dict,
    window: Window,
    now: datetime,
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
                task_type=task_type,
                parameters=parameters,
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
    for step in (
        expire_tasks,
        alert_offline_hosts,
        alert_stale_inventories,
        alert_expiring_grants,
        refresh_exposures,
        alert_exposures,
    ):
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
