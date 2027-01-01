import secrets
from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.app import models, schemas, schemas_fleet
from api.app.config import Settings, get_settings
from api.app.database import get_db
from api.app.deps import Principal, get_principal, require_role
from api.app.errors import problem
from api.app.pagination import apply_cursor, split_page
from api.app.services import exposure, fleet
from api.app.services.audit import audit

router = APIRouter(prefix="/hosts", tags=["hosts"])

NO_NUL = r"^[^\x00]*$"


def fleet_admin(
    principal: Principal = Depends(require_role("admin")),
    settings: Settings = Depends(get_settings),
) -> Principal:
    """Admin, and refuse to manage root on every host behind the publicly known token."""
    if not settings.parsed_api_tokens() and settings.api_token == "change-me":
        raise problem(
            503,
            "Service Unavailable",
            "Set API_TOKEN or API_TOKENS to a non-default value to manage the fleet",
        )
    return principal


def _host_out(host: models.Host, settings: Settings, model=schemas_fleet.HostOut):
    out = model.model_validate(host)
    out.offline = host.status == fleet.HOST_ACTIVE and not fleet.is_online(
        host, models.now_utc(), settings
    )
    return out


def _lock_host(db: Session, host_id: UUID) -> models.Host:
    host = db.scalar(
        select(models.Host)
        .where(models.Host.id == host_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if host is None:
        raise problem(404, "Not Found", "Host not found")
    return host


@router.get("", response_model=schemas.CursorPage)
def list_hosts(
    limit: int = 50,
    cursor: str | None = None,
    group: str | None = Query(default=None, max_length=100, pattern=NO_NUL),
    status: str | None = Query(default=None, max_length=20, pattern=NO_NUL),
    offline: bool | None = None,
    kev: bool | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: Principal = Depends(get_principal),
):
    stmt = select(models.Host)
    if group:
        stmt = stmt.where(models.Host.host_group == group)
    if status:
        stmt = stmt.where(models.Host.status == status)
    if offline is not None:
        cutoff = models.now_utc() - timedelta(minutes=settings.fleet_offline_after_minutes)
        if offline:
            stmt = stmt.where(
                models.Host.status == fleet.HOST_ACTIVE,
                or_(models.Host.last_seen_at.is_(None), models.Host.last_seen_at <= cutoff),
            )
        else:
            stmt = stmt.where(models.Host.last_seen_at > cutoff)
    if kev is not None:
        stmt = stmt.where(
            models.Host.status == fleet.HOST_ACTIVE,
            models.Host.kev_count > 0 if kev else models.Host.kev_count == 0,
        )
    rows, next_cursor = split_page(
        list(db.scalars(apply_cursor(stmt, models.Host, cursor, limit))), limit
    )
    return schemas.CursorPage(
        items=[_host_out(row, settings).model_dump(mode="json") for row in rows],
        next_cursor=next_cursor,
    )


@router.get("/summary", response_model=schemas_fleet.HostSummaryOut)
def host_summary(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: Principal = Depends(get_principal),
):
    now = models.now_utc()
    cutoff = now - timedelta(minutes=settings.fleet_offline_after_minutes)
    host, task, policy = models.Host, models.HostTask, models.PatchPolicy
    active = host.status == fleet.HOST_ACTIVE

    def count(model, *conditions) -> int:
        return db.scalar(select(func.count()).select_from(model).where(*conditions))

    intel = exposure.intel_status(db, now, fleet.aware, settings.kev_sync_enabled)
    return schemas_fleet.HostSummaryOut(
        total=count(host),
        active=count(host, active),
        revoked=count(host, host.status == fleet.HOST_REVOKED),
        offline=count(host, active, or_(host.last_seen_at.is_(None), host.last_seen_at <= cutoff)),
        stale_inventory=count(host, *fleet.inventory_stale_conditions(now, settings)),
        reboot_required=count(host, active, host.reboot_required.is_(True)),
        with_security_updates=count(host, active, host.security_updates > 0),
        active_tasks=count(task, task.status.in_(fleet.ACTIVE_TASK_STATUSES)),
        failed_tasks_24h=count(
            task, task.status == fleet.TASK_FAILED, task.completed_at > now - timedelta(hours=24)
        ),
        halted_policies=count(policy, policy.halted_at.is_not(None)),
        actions_enabled=settings.fleet_actions_enabled,
        with_kev=count(host, active, host.kev_count > 0),
        kev_sync_enabled=intel["kev_sync_enabled"],
        kev_data_stale=intel["stale"],
    )


@router.get("/intel-status", response_model=schemas_fleet.IntelStatusOut)
def intel_status(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: Principal = Depends(get_principal),
):
    return exposure.intel_status(db, models.now_utc(), fleet.aware, settings.kev_sync_enabled)


@router.post("/enrollment-tokens", response_model=schemas_fleet.EnrollmentTokenOut, status_code=201)
def create_enrollment_token(
    payload: schemas_fleet.EnrollmentTokenCreate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    token = secrets.token_urlsafe(32)
    row = models.HostEnrollmentToken(
        label=payload.label,
        token_hash=fleet.hash_secret(token),
        host_group=payload.host_group,
        ring=payload.ring,
        expires_at=models.now_utc() + timedelta(minutes=payload.expires_in_minutes),
        created_by=principal.actor,
    )
    db.add(row)
    db.flush()
    audit(
        db,
        principal.actor,
        principal.role,
        "host.enrollment_token.create",
        "host_enrollment_token",
        str(row.id),
        label=row.label,
        host_group=row.host_group,
        ring=row.ring,
    )
    db.commit()
    return schemas_fleet.EnrollmentTokenOut(
        id=row.id,
        token=token,
        label=row.label,
        host_group=row.host_group,
        ring=row.ring,
        expires_at=row.expires_at,
    )


@router.get("/{host_id}", response_model=schemas_fleet.HostDetailOut)
def get_host(
    host_id: UUID,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: Principal = Depends(get_principal),
):
    host = db.get(models.Host, host_id)
    if host is None:
        raise problem(404, "Not Found", "Host not found")
    out = _host_out(host, settings, schemas_fleet.HostDetailOut)
    found, kev = models.HostExposure, models.KevEntry
    rows = db.execute(
        select(found, kev)
        .join(kev, kev.cve == found.cve)
        .where(found.host_id == host.id)
        .order_by(kev.due_date.asc().nulls_last(), found.cve)
    )
    out.exposures = [
        schemas_fleet.ExposureOut(
            cve=row.cve,
            package=row.package,
            first_seen_at=row.first_seen_at,
            name=entry.name,
            due_date=entry.due_date,
            ransomware=entry.ransomware,
        )
        for row, entry in rows
    ]
    return out


@router.patch("/{host_id}", response_model=schemas_fleet.HostOut)
def update_host(
    host_id: UUID,
    payload: schemas_fleet.HostUpdate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(fleet_admin),
):
    host = _lock_host(db, host_id)
    changes = payload.model_dump(exclude_unset=True)
    if "host_group" in changes and changes["host_group"] != host.host_group:
        # Queued policy tasks were planned under the old group's policy.
        queued = db.scalars(
            select(models.HostTask)
            .where(
                models.HostTask.host_id == host.id,
                models.HostTask.status == fleet.TASK_QUEUED,
                models.HostTask.policy_id.is_not(None),
            )
            .with_for_update()
        )
        for task in queued:
            fleet.finish_task(
                db,
                settings,
                task,
                status=fleet.TASK_CANCELLED,
                now=models.now_utc(),
                error=fleet.CANCEL_HOST_MOVED,
            )
    for field, value in changes.items():
        setattr(host, field, value)
    audit(db, principal.actor, principal.role, "host.update", "host", str(host.id), **changes)
    db.commit()
    return _host_out(host, settings)


@router.post("/{host_id}/revoke", response_model=schemas_fleet.HostOut)
def revoke_host(
    host_id: UUID,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(fleet_admin),
):
    host = _lock_host(db, host_id)
    host.status = fleet.HOST_REVOKED
    cancelled = fleet.cancel_tasks(
        db,
        now=models.now_utc(),
        reason="host revoked",
        host_id=host.id,
        statuses=fleet.ACTIVE_TASK_STATUSES,
    )
    audit(
        db,
        principal.actor,
        principal.role,
        "host.revoke",
        "host",
        str(host.id),
        cancelled_tasks=cancelled,
    )
    db.commit()
    return _host_out(host, settings)


@router.post("/{host_id}/tasks", response_model=schemas_fleet.HostTaskOut, status_code=201)
def create_host_task(
    host_id: UUID,
    payload: schemas_fleet.HostTaskCreate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    host = _lock_host(db, host_id)
    if host.status != fleet.HOST_ACTIVE:
        raise problem(409, "Conflict", "Host is revoked")
    if payload.task_type == "update_agent" and not fleet.latest_release(db):
        raise problem(409, "Conflict", "No agent release has been uploaded")
    now = models.now_utc()
    task = models.HostTask(
        host_id=host.id,
        task_type=payload.task_type,
        parameters=payload.parameters,
        expires_at=now + timedelta(minutes=payload.expires_in_minutes),
        created_by=principal.actor,
        created_at=now,
    )
    db.add(task)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise problem(409, "Conflict", "Host already has an active task") from exc
    audit(
        db,
        principal.actor,
        principal.role,
        "host_task.create",
        "host_task",
        str(task.id),
        host_id=str(host.id),
        task_type=task.task_type,
        parameters=task.parameters,
        manual=True,
    )
    db.commit()
    out = schemas_fleet.HostTaskOut.model_validate(task)
    out.hostname = host.hostname
    return out
