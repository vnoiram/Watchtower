from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime
from uuid import UUID

from sqlalchemy import Select, tuple_

from api.app.errors import problem

MAX_PAGE_SIZE = 100


def clamp_limit(limit: int) -> int:
    return max(1, min(limit, MAX_PAGE_SIZE))


def encode_cursor(created_at: datetime, item_id: UUID) -> str:
    raw = f"{created_at.isoformat()}|{item_id}"
    return urlsafe_b64encode(raw.encode()).decode()


def decode_cursor(cursor: str | None) -> tuple[datetime, UUID] | None:
    if not cursor:
        return None
    try:
        raw = urlsafe_b64decode(cursor.encode()).decode()
        created_at, item_id = raw.split("|", 1)
        return datetime.fromisoformat(created_at), UUID(item_id)
    except ValueError as exc:
        raise problem(400, "Bad Request", "Invalid pagination cursor") from exc


def apply_cursor(stmt: Select, model, cursor: str | None, limit: int) -> Select:
    decoded = decode_cursor(cursor)
    if decoded:
        created_at, item_id = decoded
        stmt = stmt.where(tuple_(model.created_at, model.id) > (created_at, item_id))
    return stmt.order_by(model.created_at.asc(), model.id.asc()).limit(clamp_limit(limit) + 1)


def split_page(rows: list, limit: int) -> tuple[list, str | None]:
    """Cut the probe row fetched by apply_cursor and derive the next cursor."""
    size = clamp_limit(limit)
    if len(rows) <= size:
        return rows, None
    last = rows[size - 1]
    return rows[:size], encode_cursor(last.created_at, last.id)
