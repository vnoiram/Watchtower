from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.app import models, schemas, schemas_fleet
from api.app.database import get_db
from api.app.deps import Principal, get_principal
from api.app.errors import problem
from api.app.pagination import apply_cursor, split_page
from api.app.routers.hosts import fleet_admin
from api.app.services import fleet
from api.app.services.audit import audit

router = APIRouter(prefix="/patch-policies", tags=["patch-policies"])

DUPLICATE = "A policy with this name or host group already exists"


def _out(policy: models.PatchPolicy) -> schemas_fleet.PatchPolicyOut:
    return schemas_fleet.PatchPolicyOut.model_validate(policy)


def _lock_policy(db: Session, policy_id: UUID) -> models.PatchPolicy:
    policy = db.scalar(
        select(models.PatchPolicy)
        .where(models.PatchPolicy.id == policy_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if policy is None:
        raise problem(404, "Not Found", "Patch policy not found")
    return policy


def _audit(db: Session, principal: Principal, action: str, policy: models.PatchPolicy, **metadata):
    audit(
        db,
        principal.actor,
        principal.role,
        action,
        "patch_policy",
        str(policy.id),
        **metadata,
    )


@router.get("", response_model=schemas.CursorPage)
def list_patch_policies(
    limit: int = 50,
    cursor: str | None = None,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_principal),
):
    stmt = apply_cursor(select(models.PatchPolicy), models.PatchPolicy, cursor, limit)
    rows, next_cursor = split_page(list(db.scalars(stmt)), limit)
    return schemas.CursorPage(
        items=[_out(row).model_dump(mode="json") for row in rows], next_cursor=next_cursor
    )


@router.post("", response_model=schemas_fleet.PatchPolicyOut, status_code=201)
def create_patch_policy(
    payload: schemas_fleet.PatchPolicyCreate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    policy = models.PatchPolicy(**payload.model_dump())
    db.add(policy)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise problem(409, "Conflict", DUPLICATE) from exc
    _audit(
        db,
        principal,
        "patch_policy.create",
        policy,
        host_group=policy.host_group,
        enabled=policy.enabled,
        reboot=policy.reboot,
    )
    db.commit()
    return _out(policy)


@router.patch("/{policy_id}", response_model=schemas_fleet.PatchPolicyOut)
def update_patch_policy(
    policy_id: UUID,
    payload: schemas_fleet.PatchPolicyUpdate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    policy = _lock_policy(db, policy_id)
    changes = payload.model_dump(exclude_unset=True)
    soak = changes.get("soak_minutes", policy.soak_minutes)
    duration = changes.get("window_duration_minutes", policy.window_duration_minutes)
    if soak >= duration:
        raise problem(
            422,
            "Unprocessable Content",
            "soak_minutes must be shorter than window_duration_minutes",
        )
    changed = {field for field, value in changes.items() if value != getattr(policy, field)}
    for field, value in changes.items():
        setattr(policy, field, value)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise problem(409, "Conflict", DUPLICATE) from exc

    reason = None
    if changes.get("enabled") is False:
        # Disabling also ends a run-now override, so re-enabling cannot resurrect it.
        policy.override_started_at = None
        policy.override_until = None
        reason = fleet.CANCEL_POLICY_DISABLED
    elif "host_group" in changed:
        reason = fleet.CANCEL_POLICY_CHANGED
    elif changed - {"name"}:
        # Queued tasks carry the old terms; the next tick plans them again.
        reason = fleet.CANCEL_POLICY_UPDATED
    # The start time is kept, so this cannot be used to open urgent windows back to back.
    if (
        changes.get("enabled") is False
        or "host_group" in changed
        or policy.kev_action != fleet.KEV_APPLY
    ):
        policy.urgent_until = None
    if reason:
        fleet.cancel_tasks(db, now=models.now_utc(), reason=reason, policy_id=policy.id)
    _audit(db, principal, "patch_policy.update", policy, changes=sorted(changes))
    db.commit()
    return _out(policy)


@router.post("/{policy_id}/resume", response_model=schemas_fleet.PatchPolicyOut)
def resume_patch_policy(
    policy_id: UUID,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    policy = _lock_policy(db, policy_id)
    if policy.halted_at is None:
        raise problem(409, "Conflict", "Patch policy is not halted")
    policy.halted_at = None
    policy.halt_reason = None
    policy.resumed_at = models.now_utc()
    _audit(db, principal, "patch_policy.resume", policy)
    db.commit()
    return _out(policy)


@router.post("/{policy_id}/run-now", response_model=schemas_fleet.PatchPolicyOut)
def run_patch_policy_now(
    policy_id: UUID,
    payload: schemas_fleet.RunNowRequest | None = None,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    payload = payload or schemas_fleet.RunNowRequest()
    policy = _lock_policy(db, policy_id)
    if not policy.enabled or policy.halted_at is not None:
        raise problem(409, "Conflict", "Patch policy is disabled or halted")
    if payload.duration_minutes <= policy.soak_minutes:
        raise problem(
            409, "Conflict", "duration_minutes must exceed soak_minutes or later rings never run"
        )
    now = models.now_utc()
    policy.override_started_at = now
    policy.override_until = now + timedelta(minutes=payload.duration_minutes)
    _audit(
        db,
        principal,
        "patch_policy.run_now",
        policy,
        duration_minutes=payload.duration_minutes,
    )
    db.commit()
    return _out(policy)
