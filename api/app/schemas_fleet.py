import base64
import hashlib
import json
import math
import re
from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    field_validator,
    model_serializer,
    model_validator,
)

from api.app.services.fleet import aware, parse_version

MAX_RESULT_BYTES = 256 * 1024
MAX_ERROR_CHARS = 8192
MAX_JSON_DEPTH = 32
MAX_UPDATE_CVES = 2000
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")

UtcDatetime = Annotated[datetime, AfterValidator(aware)]
Name = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=100, pattern=r"^[^\x00-\x1f\x7f]+$"
    ),
]
Ring = Annotated[StrictInt, Field(ge=0, le=1000)]


def _sanitize(value: Any, depth: int = 0) -> Any:
    """Drop what PostgreSQL cannot store: NUL, lone surrogates and non-finite numbers."""
    # Truncate rather than reject: a validation error echoes its input, and echoing a deeply
    # nested one overflows the stack.
    if depth > MAX_JSON_DEPTH:
        return None
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {
            _sanitize(key, depth + 1): _sanitize(item, depth + 1) for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize(item, depth + 1) for item in value]
    return value


class AgentModel(BaseModel):
    """Agent payloads: unknown fields are ignored so newer agents keep working."""

    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def sanitize(cls, data: Any) -> Any:
        return _sanitize(data)


class Facts(AgentModel):
    os_id: str | None = Field(default=None, max_length=100)
    os_name: str | None = Field(default=None, max_length=255)
    os_version: str | None = Field(default=None, max_length=100)
    kernel: str | None = Field(default=None, max_length=255)
    arch: str | None = Field(default=None, max_length=100)
    agent_version: str | None = Field(default=None, max_length=100)
    boot_id: str | None = Field(default=None, max_length=100)
    reboot_required: bool = False
    hostname: str | None = Field(default=None, max_length=255)
    # The group the host demands signed grants for; unset when it requires none.
    grant_group: str | None = Field(default=None, max_length=100)
    self_update: bool = False


class PackageUpdate(AgentModel):
    name: str = Field(max_length=256)
    current: str | None = Field(default=None, max_length=256)
    candidate: str | None = Field(default=None, max_length=256)
    security: bool = False
    # Used to tell which updates fix exploited vulnerabilities; older agents send none.
    source: str | None = Field(default=None, max_length=256)
    source_current: str | None = Field(default=None, max_length=256)
    source_candidate: str | None = Field(default=None, max_length=256)
    cves: list[str] = Field(default_factory=list)

    @field_validator("cves", mode="before")
    @classmethod
    def only_cve_ids(cls, value: Any) -> list[str]:
        if not isinstance(value, list):
            return []
        valid = (item for item in value if isinstance(item, str) and CVE_RE.fullmatch(item))
        return list(dict.fromkeys(valid))[:MAX_UPDATE_CVES]

    @model_serializer(mode="wrap")
    def without_absent_details(self, handler):
        data = handler(self)
        for key in ("source", "source_current", "source_candidate", "cves"):
            if not data[key]:
                del data[key]
        return data


UnitName = Annotated[str, StringConstraints(max_length=256)]
Reason = Annotated[str, StringConstraints(max_length=512)]


class Inventory(AgentModel):
    updates: list[PackageUpdate] = Field(default_factory=list, max_length=5000)
    stale_services: list[UnitName] = Field(default_factory=list, max_length=500)
    failed_units: list[UnitName] = Field(default_factory=list, max_length=500)
    reboot_reasons: list[Reason] = Field(default_factory=list, max_length=500)


class EnrollRequest(AgentModel):
    token: str = Field(min_length=1, max_length=200)
    machine_id: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=255)
    facts: Facts = Field(default_factory=Facts)


class EnrollResponse(BaseModel):
    host_id: UUID
    credential: str


class CheckinRequest(AgentModel):
    facts: Facts
    inventory: Inventory | None = None


class AgentTask(BaseModel):
    id: UUID
    task_type: str
    parameters: dict[str, Any]
    reboot_within_seconds: int
    # Passed through as uploaded: hosts verify it, the tower cannot.
    grant: dict[str, str] | None = None
    release: dict[str, str] | None = None


class AgentReleaseRequest(AgentModel):
    version: str = Field(max_length=20)


class AgentReleaseContent(BaseModel):
    content: str


class CheckinResponse(BaseModel):
    task: AgentTask | None = None
    inventory_requested: bool = False


class TaskResultRequest(AgentModel):
    status: Literal["succeeded", "failed"]
    error: str | None = None
    result: dict[str, Any] = Field(default_factory=dict)

    @field_validator("error")
    @classmethod
    def keep_error_tail(cls, value: str | None) -> str | None:
        return value[-MAX_ERROR_CHARS:] if value else value

    @field_validator("result")
    @classmethod
    def bounded_result(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value).encode()) > MAX_RESULT_BYTES:
            raise ValueError("result is larger than 256 KiB")
        return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PatchModel(StrictModel):
    @model_validator(mode="before")
    @classmethod
    def reject_null(cls, data: Any) -> Any:
        if isinstance(data, dict) and any(value is None for value in data.values()):
            raise ValueError("null is not allowed")
        return data


class NoParameters(StrictModel):
    pass


class ApplyPatchesParameters(StrictModel):
    scope: Literal["security", "all"] = "security"
    restart_services: StrictBool = True
    reboot: Literal["never", "if_required"] = "never"


TaskType = Literal[
    "refresh_inventory", "apply_patches", "restart_services", "reboot", "update_agent"
]
TASK_PARAMETERS: dict[str, type[StrictModel]] = {
    "refresh_inventory": NoParameters,
    "apply_patches": ApplyPatchesParameters,
    "restart_services": NoParameters,
    "reboot": NoParameters,
    "update_agent": NoParameters,
}


class HostTaskCreate(StrictModel):
    task_type: TaskType
    parameters: dict[str, Any] = Field(default_factory=dict, max_length=10)
    expires_in_minutes: StrictInt = Field(default=60, ge=5, le=1440)

    @model_validator(mode="after")
    def validate_parameters(self) -> "HostTaskCreate":
        model = TASK_PARAMETERS[self.task_type]
        self.parameters = model.model_validate(self.parameters).model_dump()
        return self


class EnrollmentTokenCreate(StrictModel):
    label: Name
    host_group: Name
    ring: Ring = 0
    expires_in_minutes: StrictInt = Field(default=60, ge=5, le=1440)


class EnrollmentTokenOut(BaseModel):
    id: UUID
    token: str
    label: str
    host_group: str
    ring: int
    expires_at: UtcDatetime


class HostUpdate(PatchModel):
    host_group: Name | None = None
    ring: Ring | None = None


class HostOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    machine_id: str
    hostname: str
    host_group: str
    ring: int
    status: str
    os_id: str | None
    os_name: str | None
    os_version: str | None
    kernel: str | None
    arch: str | None
    agent_version: str | None
    grant_group: str | None
    self_update: bool
    last_seen_at: UtcDatetime | None
    inventory_at: UtcDatetime | None
    pending_updates: int
    security_updates: int
    reboot_required: bool
    created_at: UtcDatetime
    offline: bool = False
    kev_count: int


class ExposureOut(BaseModel):
    cve: str
    package: str
    first_seen_at: UtcDatetime
    name: str
    due_date: date | None
    ransomware: bool


class HostDetailOut(HostOut):
    boot_id: str | None
    inventory: dict[str, Any]
    exposures: list[ExposureOut] = Field(default_factory=list)


class IntelStatusOut(BaseModel):
    last_synced_at: UtcDatetime | None
    kev_entries: int
    kev_sync_enabled: bool
    stale: bool


class HostSummaryOut(BaseModel):
    total: int
    active: int
    revoked: int
    offline: int
    stale_inventory: int
    reboot_required: int
    with_security_updates: int
    active_tasks: int
    failed_tasks_24h: int
    halted_policies: int
    actions_enabled: bool
    with_kev: int
    kev_sync_enabled: bool
    kev_data_stale: bool


class HostTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_id: UUID
    hostname: str | None = None
    policy_id: UUID | None
    task_type: str
    parameters: dict[str, Any]
    status: str
    expires_at: UtcDatetime
    dispatched_at: UtcDatetime | None
    completed_at: UtcDatetime | None
    result: dict[str, Any]
    error: str | None
    created_by: str
    created_at: UtcDatetime


WindowDay = Annotated[StrictInt, Field(ge=0, le=6)]
Scope = Literal["security", "all"]
RebootMode = Literal["never", "if_required"]
KevAction = Literal["notify", "apply"]
StartMinute = Annotated[StrictInt, Field(ge=0, le=1439)]
Duration = Annotated[StrictInt, Field(ge=30, le=1440)]
Limit = Annotated[StrictInt, Field(ge=1, le=100)]
Soak = Annotated[StrictInt, Field(ge=0, le=1439)]


def _unique_days(value: list[int] | None) -> list[int] | None:
    return None if value is None else sorted(set(value))


WindowDays = Annotated[list[WindowDay], Field(max_length=7), AfterValidator(_unique_days)]


class PatchPolicyCreate(StrictModel):
    name: Name
    host_group: Name
    enabled: StrictBool = False
    scope: Scope = "security"
    window_days: WindowDays = Field(default_factory=list)
    window_start_minute: StartMinute = 0
    window_duration_minutes: Duration = 180
    restart_services: StrictBool = True
    reboot: RebootMode = "never"
    max_concurrent: Limit = 1
    max_failures: Limit = 1
    soak_minutes: Soak = 30
    kev_action: KevAction = "notify"
    update_agent: StrictBool = False

    @model_validator(mode="after")
    def soak_fits_window(self) -> "PatchPolicyCreate":
        if self.soak_minutes >= self.window_duration_minutes:
            raise ValueError("soak_minutes must be shorter than window_duration_minutes")
        return self


class PatchPolicyUpdate(PatchModel):
    name: Name | None = None
    host_group: Name | None = None
    enabled: StrictBool | None = None
    scope: Scope | None = None
    window_days: WindowDays | None = None
    window_start_minute: StartMinute | None = None
    window_duration_minutes: Duration | None = None
    restart_services: StrictBool | None = None
    reboot: RebootMode | None = None
    max_concurrent: Limit | None = None
    max_failures: Limit | None = None
    soak_minutes: Soak | None = None
    kev_action: KevAction | None = None
    update_agent: StrictBool | None = None


class RunNowRequest(StrictModel):
    duration_minutes: Duration = 180


class PatchPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    host_group: str
    enabled: bool
    scope: str
    window_days: list[int]
    window_start_minute: int
    window_duration_minutes: int
    restart_services: bool
    reboot: str
    max_concurrent: int
    max_failures: int
    soak_minutes: int
    override_started_at: UtcDatetime | None
    override_until: UtcDatetime | None
    halted_at: UtcDatetime | None
    halt_reason: str | None
    resumed_at: UtcDatetime | None
    kev_action: str
    update_agent: bool
    urgent_started_at: UtcDatetime | None
    urgent_until: UtcDatetime | None
    created_at: UtcDatetime
    updated_at: UtcDatetime


MAX_GRANT_PAYLOAD = 16 * 1024
MAX_GRANT_SECONDS = 400 * 86400


def _exact_group(value: str) -> str:
    if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("group names have no surrounding spaces or control characters")
    return value


GrantGroup = Annotated[
    str, StringConstraints(min_length=1, max_length=100), AfterValidator(_exact_group)
]
EpochSeconds = Annotated[StrictInt, Field(ge=0, lt=2**40)]


class GrantWindow(StrictModel):
    days: list[WindowDay] = Field(min_length=1, max_length=7)
    start_minute: StartMinute
    duration_minutes: Annotated[StrictInt, Field(ge=1, le=1440)]


class GrantRule(StrictModel):
    actions: list[Literal["apply_patches", "restart_services", "reboot"]] = Field(
        min_length=1, max_length=3
    )
    scope: Scope
    windows: list[GrantWindow] | None = Field(min_length=1, max_length=20)


class GrantPayload(StrictModel):
    type: Literal["watchtower-grant"]
    groups: list[GrantGroup] = Field(min_length=1, max_length=50)
    issued_at: EpochSeconds
    expires_at: EpochSeconds
    rules: list[GrantRule] = Field(max_length=20)

    @model_validator(mode="after")
    def bounded_validity(self) -> "GrantPayload":
        if not 0 < self.expires_at - self.issued_at <= MAX_GRANT_SECONDS:
            raise ValueError("expires_at must be after issued_at, by 400 days at most")
        return self


class OperatorGrantCreate(StrictModel):
    """A signed document. Only its structure is checked here; hosts check the signature."""

    payload: str = Field(max_length=(MAX_GRANT_PAYLOAD + 2) // 3 * 4)
    signature: str = Field(min_length=1, max_length=1368, pattern=r"^[A-Za-z0-9+/]+={0,2}$")
    _grant: GrantPayload

    @model_validator(mode="after")
    def decode_payload(self) -> "OperatorGrantCreate":
        raw = base64.b64decode(self.payload, validate=True)
        if len(raw) > MAX_GRANT_PAYLOAD:
            raise ValueError("payload is larger than 16 KiB")
        # Decoded first: a validation error echoes its input, and bytes may not be encodable.
        self._grant = GrantPayload.model_validate_json(raw.decode("utf-8"))
        return self

    @property
    def grant(self) -> GrantPayload:
        return self._grant


class OperatorGrantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    host_group: str
    issued_at: UtcDatetime
    expires_at: UtcDatetime
    payload: str
    signature: str
    created_by: str
    created_at: UtcDatetime


class OperatorGrantCreated(BaseModel):
    grants: list[OperatorGrantOut]
    # A reminder that an accepted upload may still be refused by every host.
    signature_verified: bool = False


MAX_RELEASE_BYTES = 512 * 1024


class ReleasePayload(StrictModel):
    type: Literal["watchtower-agent-release"]
    version: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: Annotated[StrictInt, Field(ge=1, le=MAX_RELEASE_BYTES)]
    issued_at: EpochSeconds

    @field_validator("version")
    @classmethod
    def numeric_version(cls, value: str) -> str:
        if parse_version(value) is None:
            raise ValueError("version must be x.y.z")
        return value


class AgentReleaseCreate(StrictModel):
    """A signed release and its file. Hosts check the signature, the tower cannot."""

    payload: str = Field(max_length=(MAX_GRANT_PAYLOAD + 2) // 3 * 4)
    signature: str = Field(min_length=1, max_length=1368, pattern=r"^[A-Za-z0-9+/]+={0,2}$")
    content: str = Field(max_length=(MAX_RELEASE_BYTES + 2) // 3 * 4)
    _release: ReleasePayload
    _data: bytes

    @model_validator(mode="after")
    def decode(self) -> "AgentReleaseCreate":
        # Decoded to str first: a validation error about bytes cannot be echoed back.
        raw = base64.b64decode(self.payload, validate=True).decode("utf-8")
        self._release = ReleasePayload.model_validate_json(raw)
        self._data = base64.b64decode(self.content, validate=True)
        if (
            len(self._data) != self._release.size
            or hashlib.sha256(self._data).hexdigest() != self._release.sha256
        ):
            raise ValueError("content does not match the signed size and sha256")
        return self

    @property
    def release(self) -> ReleasePayload:
        return self._release

    @property
    def data(self) -> bytes:
        return self._data


class AgentReleaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    version: str
    sha256: str
    size: int
    created_by: str
    created_at: UtcDatetime
