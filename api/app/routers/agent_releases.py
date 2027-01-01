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
from api.app.services.audit import audit

router = APIRouter(prefix="/agent-releases", tags=["agent-releases"])


@router.get("", response_model=schemas.CursorPage)
def list_agent_releases(
    limit: int = 50,
    cursor: str | None = None,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_principal),
):
    release = models.AgentRelease
    # Columns, not the entity: the files must not be loaded.
    stmt = select(*(getattr(release, name) for name in schemas_fleet.AgentReleaseOut.model_fields))
    rows = db.execute(apply_cursor(stmt, release, cursor, limit)).all()
    rows, next_cursor = split_page(list(rows), limit)
    return schemas.CursorPage(
        items=[
            schemas_fleet.AgentReleaseOut.model_validate(row).model_dump(mode="json")
            for row in rows
        ],
        next_cursor=next_cursor,
    )


@router.post("", response_model=schemas_fleet.AgentReleaseOut, status_code=201)
def create_agent_release(
    document: schemas_fleet.AgentReleaseCreate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    release = document.release
    row = models.AgentRelease(
        version=release.version,
        sha256=release.sha256,
        size=release.size,
        payload=document.payload,
        signature=document.signature,
        content=document.data,
        created_by=principal.actor,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise problem(409, "Conflict", "This version has already been uploaded") from exc
    audit(
        db,
        principal.actor,
        principal.role,
        "agent_release.create",
        "agent_release",
        str(row.id),
        version=row.version,
        sha256=row.sha256,
    )
    db.commit()
    return schemas_fleet.AgentReleaseOut.model_validate(row)
