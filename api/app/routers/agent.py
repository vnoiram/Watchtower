import base64
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.app import models, schemas, schemas_fleet
from api.app.config import Settings, get_settings
from api.app.database import get_db
from api.app.errors import problem
from api.app.services import fleet
from api.app.services.audit import audit

router = APIRouter(prefix="/agent", tags=["agent"])

AGENT_PATH = "/v1/agent"
# The release upload is bounded here too: its body is read before the caller is checked.
BOUNDED_PATHS = (AGENT_PATH, "/v1/agent-releases")
MAX_BODY_BYTES = 1024 * 1024
CREDENTIAL_PREFIX = "wta_"
INVENTORY_REQUEST_AFTER = timedelta(hours=12)
FACT_FIELDS = (
    "os_id",
    "os_name",
    "os_version",
    "kernel",
    "arch",
    "agent_version",
    "boot_id",
    "grant_group",
    "self_update",
)


class AgentBodyLimitMiddleware:
    """Bound request bodies before FastAPI reads them (enrollment is unauthenticated)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not _is_agent_path(scope):
            await self.app(scope, receive, send)
            return
        headers = scope["headers"]
        lengths = [value for name, value in headers if name == b"content-length"]
        # A chunked body overrides Content-Length, so the header alone proves nothing.
        chunked = any(name == b"transfer-encoding" for name, _ in headers)
        needs_length = scope["method"] in {"POST", "PUT", "PATCH"}
        if chunked or (needs_length and (len(lengths) != 1 or not lengths[0].isdigit())):
            await _reject(411, "Length Required", "Content-Length is required")(
                scope, receive, send
            )
            return
        if any(value.isdigit() and int(value) > MAX_BODY_BYTES for value in lengths):
            await _too_large()(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return
            body.extend(message.get("body", b""))
            if len(body) > MAX_BODY_BYTES:
                await _too_large()(scope, receive, send)
                return
            if not message.get("more_body"):
                break

        replayed = False

        async def replay():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


def _is_agent_path(scope) -> bool:
    path = scope["path"]
    root_path = scope.get("root_path", "")
    candidates = [path]
    if root_path and path.startswith(root_path):
        candidates.append(path[len(root_path) :])
    return any(
        candidate == bounded or candidate.startswith(bounded + "/")
        for candidate in candidates
        for bounded in BOUNDED_PATHS
    )


def _reject(status: int, title: str, detail: str) -> JSONResponse:
    payload = schemas.ProblemDetails(title=title, status=status, detail=detail)
    return JSONResponse(status_code=status, content=payload.model_dump())


def _too_large() -> JSONResponse:
    return _reject(413, "Content Too Large", "Request body exceeds 1 MiB")


@dataclass(frozen=True)
class AgentIdentity:
    host_id: UUID
    credential_hash: str


def _unauthorized():
    return problem(401, "Unauthorized", "Missing or invalid agent credential")


def get_agent(
    authorization: Annotated[str | None, Header()] = None,
    db: Session = Depends(get_db),
) -> AgentIdentity:
    scheme, _, credential = (authorization or "").partition(" ")
    if scheme != "Bearer" or not credential.startswith(CREDENTIAL_PREFIX):
        raise _unauthorized()
    credential_hash = fleet.hash_secret(credential)
    host_id = db.scalar(
        select(models.Host.id).where(
            models.Host.credential_hash == credential_hash,
            models.Host.status == fleet.HOST_ACTIVE,
        )
    )
    if host_id is None:
        raise _unauthorized()
    return AgentIdentity(host_id=host_id, credential_hash=credential_hash)


def _lock_host(db: Session, agent: AgentIdentity) -> models.Host:
    """Lock the host row and re-check the credential: it may have been revoked meanwhile."""
    host = db.scalar(
        select(models.Host)
        .where(
            models.Host.id == agent.host_id,
            models.Host.status == fleet.HOST_ACTIVE,
            models.Host.credential_hash == agent.credential_hash,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if host is None:
        raise _unauthorized()
    return host


def _apply_facts(host: models.Host, facts: schemas_fleet.Facts) -> None:
    for field in FACT_FIELDS:
        setattr(host, field, getattr(facts, field))
    host.reboot_required = facts.reboot_required
    if facts.hostname:
        host.hostname = facts.hostname


@router.post("/enroll", response_model=schemas_fleet.EnrollResponse, status_code=201)
def enroll(payload: schemas_fleet.EnrollRequest, db: Session = Depends(get_db)):
    now = models.now_utc()
    token_hash = fleet.hash_secret(payload.token)
    token_table = models.HostEnrollmentToken
    consumed = db.execute(
        update(token_table)
        .where(
            token_table.token_hash == token_hash,
            token_table.used_at.is_(None),
            token_table.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        db.rollback()
        raise problem(401, "Unauthorized", "Invalid enrollment token")
    token = db.scalar(select(token_table).where(token_table.token_hash == token_hash))

    conflict = problem(409, "Conflict", "This machine is already enrolled; revoke it first")
    host = db.scalar(
        select(models.Host)
        .where(models.Host.machine_id == payload.machine_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if host is not None and host.status == fleet.HOST_ACTIVE:
        db.rollback()
        raise conflict
    reused = host is not None
    if host is None:
        host = models.Host(machine_id=payload.machine_id)
        db.add(host)

    credential = CREDENTIAL_PREFIX + secrets.token_urlsafe(32)
    host.credential_hash = fleet.hash_secret(credential)
    host.status = fleet.HOST_ACTIVE
    host.host_group = token.host_group
    host.ring = token.ring
    host.hostname = payload.hostname
    _apply_facts(host, payload.facts)
    host.last_seen_at = now
    host.offline_alerted_at = None
    host.inventory_alerted_at = None
    if reused:
        # A new enrollment: the grace period for the first inventory starts again.
        host.created_at = now
    host.inventory = {}
    host.inventory_at = None
    host.pending_updates = 0
    host.security_updates = 0
    host.kev_count = 0
    host.exposures_at = None
    if reused:
        db.execute(delete(models.HostExposure).where(models.HostExposure.host_id == host.id))
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise conflict from exc
    token.host_id = host.id
    audit(
        db,
        "agent-enrollment",
        "agent",
        "host.enroll",
        "host",
        str(host.id),
        enrollment_token_id=str(token.id),
        reused=reused,
    )
    db.commit()
    return schemas_fleet.EnrollResponse(host_id=host.id, credential=credential)


@router.post("/checkin", response_model=schemas_fleet.CheckinResponse)
def checkin(
    payload: schemas_fleet.CheckinRequest,
    agent: AgentIdentity = Depends(get_agent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    host = _lock_host(db, agent)
    now = models.now_utc()
    _apply_facts(host, payload.facts)
    host.last_seen_at = now
    host.offline_alerted_at = None
    if payload.inventory is not None:
        updates = payload.inventory.updates
        host.inventory = payload.inventory.model_dump()
        host.inventory_at = now
        host.inventory_alerted_at = None
        host.pending_updates = len(updates)
        host.security_updates = sum(1 for item in updates if item.security)

    task = _next_task(db, settings, host, now) if settings.fleet_actions_enabled else None
    requested = payload.inventory is None and (
        host.inventory_at is None or now - fleet.aware(host.inventory_at) > INVENTORY_REQUEST_AFTER
    )
    db.commit()
    return schemas_fleet.CheckinResponse(task=task, inventory_requested=requested)


def _next_task(
    db: Session, settings: Settings, host: models.Host, now
) -> schemas_fleet.AgentTask | None:
    task = db.scalar(
        select(models.HostTask)
        .where(
            models.HostTask.host_id == host.id,
            models.HostTask.status.in_(fleet.ACTIVE_TASK_STATUSES),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        return None
    # A task still marked dispatched means the previous response was lost: send it again, unless
    # its time is up, or the host would start patching outside the window.
    if task.status == fleet.TASK_DISPATCHED and fleet.aware(task.expires_at) <= now:
        fleet.finish_task(
            db, settings, task, status=fleet.TASK_EXPIRED, now=now, error="not delivered"
        )
        audit(db, f"host:{host.id}", "agent", "host_task.expire", "host_task", str(task.id))
        return None
    if task.status == fleet.TASK_QUEUED:
        if fleet.aware(task.expires_at) <= now:
            return None
        task.status = fleet.TASK_DISPATCHED
        task.dispatched_at = now
        audit(db, f"host:{host.id}", "agent", "host_task.dispatch", "host_task", str(task.id))
    grant = release = None
    if task.task_type == "update_agent":
        release = fleet.latest_release(db)
    elif task.task_type != "refresh_inventory":
        grant = fleet.latest_grant(db, host.host_group)
    return schemas_fleet.AgentTask(
        id=task.id,
        task_type=task.task_type,
        parameters=task.parameters,
        reboot_within_seconds=max(0, int((fleet.aware(task.expires_at) - now).total_seconds())),
        grant={"payload": grant.payload, "signature": grant.signature} if grant else None,
        release={"payload": release.payload, "signature": release.signature} if release else None,
    )


@router.post("/release", response_model=schemas_fleet.AgentReleaseContent)
def download_release(
    payload: schemas_fleet.AgentReleaseRequest,
    _: AgentIdentity = Depends(get_agent),
    db: Session = Depends(get_db),
):
    content = db.scalar(
        select(models.AgentRelease.content).where(models.AgentRelease.version == payload.version)
    )
    if content is None:
        raise problem(404, "Not Found", "No such release")
    return schemas_fleet.AgentReleaseContent(content=base64.b64encode(content).decode())


@router.post("/tasks/{task_id}/result")
def submit_result(
    task_id: UUID,
    payload: schemas_fleet.TaskResultRequest,
    agent: AgentIdentity = Depends(get_agent),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    # Same lock order as checkin and revoke (host, then task).
    host = _lock_host(db, agent)
    task = db.scalar(
        select(models.HostTask)
        .where(models.HostTask.id == task_id, models.HostTask.host_id == host.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise problem(404, "Not Found", "Task not found")
    now = models.now_utc()
    host.last_seen_at = now
    host.offline_alerted_at = None
    if task.status != payload.status:
        if task.status != fleet.TASK_DISPATCHED:
            raise problem(409, "Conflict", f"Task is {task.status}")
        fleet.finish_task(
            db,
            settings,
            task,
            status=payload.status,
            now=now,
            error=payload.error,
            result=payload.result,
        )
        audit(
            db,
            f"host:{host.id}",
            "agent",
            "host_task.result",
            "host_task",
            str(task.id),
            status=payload.status,
        )
    db.commit()
    return {"status": task.status}
