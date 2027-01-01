from datetime import datetime, timedelta, timezone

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

router = APIRouter(prefix="/operator-grants", tags=["operator-grants"])

# Hosts refuse anything later; stored, it would also shadow every genuine grant until then.
MAX_FUTURE = timedelta(days=1)


@router.get("", response_model=schemas.CursorPage)
def list_operator_grants(
    limit: int = 50,
    cursor: str | None = None,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_principal),
):
    stmt = apply_cursor(select(models.OperatorGrant), models.OperatorGrant, cursor, limit)
    rows, next_cursor = split_page(list(db.scalars(stmt)), limit)
    return schemas.CursorPage(
        items=[
            schemas_fleet.OperatorGrantOut.model_validate(row).model_dump(mode="json")
            for row in rows
        ],
        next_cursor=next_cursor,
    )


@router.post("", response_model=schemas_fleet.OperatorGrantCreated, status_code=201)
def create_operator_grant(
    document: schemas_fleet.OperatorGrantCreate,
    db: Session = Depends(get_db),
    principal: Principal = Depends(fleet_admin),
):
    grant = document.grant
    if grant.issued_at > (models.now_utc() + MAX_FUTURE).timestamp():
        raise problem(422, "Unprocessable Content", "issued_at is in the future")
    rows = [
        models.OperatorGrant(
            host_group=group,
            issued_at=datetime.fromtimestamp(grant.issued_at, timezone.utc),
            expires_at=datetime.fromtimestamp(grant.expires_at, timezone.utc),
            payload=document.payload,
            signature=document.signature,
            created_by=principal.actor,
        )
        for group in dict.fromkeys(grant.groups)
    ]
    db.add_all(rows)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise problem(
            409, "Conflict", "A grant with this issued_at already exists for a group"
        ) from exc
    for row in rows:
        audit(
            db,
            principal.actor,
            principal.role,
            "operator_grant.create",
            "operator_grant",
            str(row.id),
            host_group=row.host_group,
            issued_at=grant.issued_at,
            expires_at=grant.expires_at,
            rules=len(grant.rules),
        )
    db.commit()
    return schemas_fleet.OperatorGrantCreated(
        grants=[schemas_fleet.OperatorGrantOut.model_validate(row) for row in rows]
    )
