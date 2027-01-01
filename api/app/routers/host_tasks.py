from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from api.app import models, schemas, schemas_fleet
from api.app.database import get_db
from api.app.deps import Principal, get_principal
from api.app.errors import problem
from api.app.pagination import clamp_limit, decode_cursor, encode_cursor
from api.app.routers.hosts import NO_NUL, fleet_admin
from api.app.services import fleet
from api.app.services.audit import audit

router = APIRouter(prefix="/host-tasks", tags=["host-tasks"])


def _task_out(task: models.HostTask, hostname: str | None) -> schemas_fleet.HostTaskOut:
    out = schemas_fleet.HostTaskOut.model_validate(task)
    out.hostname = hostname
    return out


@router.get("", response_model=schemas.CursorPage)
def list_host_tasks(
    limit: int = 50,
    cursor: str | None = None,
    host_id: UUID | None = None,
    status: str | None = Query(default=None, max_length=20, pattern=NO_NUL),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_principal),
):
    limit = clamp_limit(limit)
    task = models.HostTask
    stmt = select(task, models.Host.hostname).join(models.Host, task.host_id == models.Host.id)
    if host_id:
        stmt = stmt.where(task.host_id == host_id)
    if status:
        stmt = stmt.where(task.status == status)
    # Newest first, unlike apply_cursor: recent tasks are what an operator looks for.
    decoded = decode_cursor(cursor)
    if decoded:
        stmt = stmt.where(tuple_(task.created_at, task.id) < decoded)
    rows = db.execute(stmt.order_by(task.created_at.desc(), task.id.desc()).limit(limit + 1)).all()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1][0].created_at, rows[-1][0].id)
    return schemas.CursorPage(
        items=[_task_out(row, hostname).model_dump(mode="json") for row, hostname in rows],
        next_cursor=next_cursor,
    )


@router.post("/{task_id}/cancel", response_model=schemas_fleet.HostTaskOut)
def cancel_host_task(
    task_id: UUID,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    task = db.scalar(
        select(models.HostTask)
        .where(models.HostTask.id == task_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise problem(404, "Not Found", "Task not found")
    if task.status != fleet.TASK_QUEUED:
        raise problem(409, "Conflict", f"Only queued tasks can be cancelled, not {task.status}")
    task.status = fleet.TASK_CANCELLED
    task.completed_at = models.now_utc()
    audit(db, principal.actor, principal.role, "host_task.cancel", "host_task", str(task.id))
    db.commit()
    host = db.get(models.Host, task.host_id)
    return _task_out(task, host.hostname if host else None)
