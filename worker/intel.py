"""Fetch the public data that says which updates fix actively exploited vulnerabilities.

CISA's KEV catalogue names the CVEs; OSV (Debian, Ubuntu, Alpine), the Arch security tracker
and Microsoft's monthly security releases say which versions fix them. Only CVE ids and release
months are sent out, never anything about the hosts. dnf and zypper hosts report CVE ids
themselves and need none of the advisory feeds.

A separate process, so that a slow or broken feed never delays patching.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from api.app.config import Settings, get_settings
from api.app.database import SessionLocal
from api.app.models import (
    AdvisoryFix,
    Host,
    HostExposure,
    IntelFetch,
    KevEntry,
    now_utc,
)
from api.app.services import exposure
from api.app.services.fleet import HOST_ACTIVE, aware

logger = logging.getLogger("watchtower.intel")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_URL = "https://api.osv.dev/v1/vulns/"
ARCH_URL = "https://security.archlinux.org/issues/all.json"
MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
MAX_RESPONSE = 64 * 1024 * 1024
MAX_REDIRECTS = 3
DOWNLOAD_LIMIT_SECONDS = 600
TIMEOUT = httpx.Timeout(30, connect=15)
HEADERS = {"User-Agent": "watchtower", "Accept": "application/json"}

CYCLE_SECONDS = 3600
# Between cycles while lookups are still outstanding; doubled each time a feed pushes back.
BACKLOG_SECONDS = 600
MAX_BACKOFF_SECONDS = 6 * 3600
OSV_BATCH = 300
OSV_PARALLEL = 4
OSV_FAMILIES = {"debian": "DEBIAN", "ubuntu": "UBUNTU", "alpine": "ALPINE"}
OSV_ECOSYSTEMS = {
    "DEBIAN": re.compile(r"Debian:[0-9]+\Z"),
    # Pro fixes count once the host can install them; FIPS and realtime builds are not followed.
    "UBUNTU": re.compile(r"Ubuntu:(Pro:)?[0-9]{2}\.[0-9]{2}(:LTS)?\Z"),
    "ALPINE": re.compile(r"Alpine:v[0-9]+\.[0-9]+\Z"),
}
FAMILY_PREFIX = {"DEBIAN": "Debian:", "UBUNTU": "Ubuntu:", "ALPINE": "Alpine:"}
# A fix is often published after the CVE enters the catalogue, so recent ones are asked daily.
RECENT_DAYS = 90
RECENT_REFRESH = timedelta(days=1)
OLD_REFRESH = timedelta(days=30)
RETRY_AFTER = timedelta(hours=1)
MSRC_MONTHS = 13
MSRC_DAILY_MONTHS = 2
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
WINDOWS_BUILD_RE = re.compile(r"10\.0\.[0-9]{5}\.[0-9]{1,9}\Z")
MAX_ITEMS = 100_000
OK, NOT_FOUND = 200, 404


class FetchError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status

    @property
    def refused(self) -> bool:
        """The server says to stop asking."""
        return self.status == 429 or self.status >= 500

    @property
    def unavailable(self) -> bool:
        """Refused, or not reachable at all."""
        return self.status == 0 or self.refused


def fetch_json(client: httpx.Client, url: str):
    """Decoded JSON, or None when there is no such document. HTTPS only, bounded in size."""
    host = urlsplit(url).hostname
    deadline = time.monotonic() + DOWNLOAD_LIMIT_SECONDS
    try:
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme != "https" or parts.hostname != host:
                raise FetchError("refusing to follow a redirect away from the feed", 400)
            with client.stream("GET", url, headers=HEADERS, follow_redirects=False) as response:
                if response.has_redirect_location:
                    url = urljoin(url, response.headers["location"])
                    continue
                if response.status_code == NOT_FOUND:
                    return None
                if response.status_code != OK:
                    raise FetchError(f"HTTP {response.status_code}", response.status_code)
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE:
                        raise FetchError("response is too large", 400)
                    if time.monotonic() > deadline:
                        raise FetchError("download took too long")
            try:
                return json.loads(bytes(body))
            except (ValueError, RecursionError) as exc:
                raise FetchError("response is not valid JSON", 400) from exc
        raise FetchError("too many redirects", 400)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise FetchError(f"{type(exc).__name__}: {exc}") from exc


# ---------------------------------------------------------------- parsing


def _require(condition: object, what: str) -> None:
    if not condition:
        raise ValueError(f"unexpected {what}")


def _text(value: object, limit: int) -> str:
    return value.replace("\x00", "")[:limit] if isinstance(value, str) else ""


def _list(value: object, what: str) -> list:
    _require(isinstance(value, list) and len(value) <= MAX_ITEMS, what)
    return value


def parse_kev(data: object) -> dict[str, dict]:
    _require(isinstance(data, dict), "KEV document")
    entries = {}
    for item in _list(data.get("vulnerabilities"), "KEV list"):
        _require(isinstance(item, dict), "KEV entry")
        cve = item.get("cveID")
        _require(isinstance(cve, str) and CVE_RE.match(cve), "KEV CVE id")
        due = item.get("dueDate")
        entries[cve] = {
            "vendor": _text(item.get("vendorProject"), 255),
            "product": _text(item.get("product"), 255),
            "name": _text(item.get("vulnerabilityName"), 500),
            "date_added": date.fromisoformat(str(item.get("dateAdded"))),
            "due_date": date.fromisoformat(str(due)) if due else None,
            "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
        }
    _require(entries, "empty KEV list")
    return entries


def _fits(platform: str, package: object, fixed: object) -> bool:
    return all(
        isinstance(value, str) and 0 < len(value) <= 255 and "\x00" not in value
        for value in (package, fixed)
    ) and (len(platform) <= 64)


def parse_osv(data: object, family: str, cve: str) -> set[tuple[str, str, str]]:
    """(platform, source package, fixed version) rows of one OSV record."""
    _require(isinstance(data, dict) and data.get("id") == f"{family}-{cve}", "OSV record")
    rows: set[tuple[str, str, str]] = set()
    if data.get("withdrawn"):
        return rows
    for affected in _list(data.get("affected", []), "OSV affected list"):
        _require(isinstance(affected, dict), "OSV affected entry")
        package = affected.get("package")
        _require(isinstance(package, dict), "OSV package")
        platform = package.get("ecosystem")
        if not isinstance(platform, str) or not OSV_ECOSYSTEMS[family].match(platform):
            continue
        for spread in _list(affected.get("ranges", []), "OSV ranges"):
            _require(isinstance(spread, dict), "OSV range")
            for event in _list(spread.get("events", []), "OSV events"):
                _require(isinstance(event, dict), "OSV event")
                if "fixed" in event and _fits(platform, package.get("name"), event["fixed"]):
                    rows.add((platform, package["name"], event["fixed"]))
    return rows


def parse_arch(data: object, kev: set[str]) -> set[tuple[str, str, str]]:
    """(CVE, package, fixed version) rows of the Arch security tracker."""
    rows = set()
    _require(data, "empty Arch tracker")
    for group in _list(data, "Arch tracker"):
        _require(isinstance(group, dict), "Arch issue group")
        fixed = group.get("fixed")
        if not fixed or group.get("status") == "Not affected":
            continue
        for cve in _list(group.get("issues"), "Arch issues"):
            if isinstance(cve, str) and cve in kev:
                for package in _list(group.get("packages"), "Arch packages"):
                    if _fits("Arch", package, fixed):
                        rows.add((cve, package, fixed))
    return rows


def parse_msrc(data: object, kev: set[str]) -> set[tuple[str, str, str]]:
    """(CVE, platform, fixed build) of one monthly release: the lowest build per platform."""
    _require(isinstance(data, dict), "MSRC document")
    tree = data.get("ProductTree")
    _require(isinstance(tree, dict), "MSRC product tree")
    families = {}
    for product in _list(tree.get("FullProductName"), "MSRC products"):
        _require(isinstance(product, dict), "MSRC product")
        name = str(product.get("Value"))
        # Office, Edge and Azure Linux are listed too.
        if name.startswith("Windows Server"):
            families[str(product.get("ProductID"))] = "WindowsServer"
        elif re.match(r"Windows 1[01] ", name):
            families[str(product.get("ProductID"))] = "Windows"
    vulnerabilities = _list(data.get("Vulnerability"), "MSRC vulnerabilities")
    _require(vulnerabilities, "empty MSRC release")
    lowest: dict[tuple[str, str], tuple[int, str]] = {}
    for vulnerability in vulnerabilities:
        _require(isinstance(vulnerability, dict), "MSRC vulnerability")
        cve = vulnerability.get("CVE")
        if not isinstance(cve, str) or cve not in kev:
            continue
        for remedy in _list(vulnerability.get("Remediations", []), "MSRC remediations"):
            _require(isinstance(remedy, dict), "MSRC remediation")
            build = remedy.get("FixedBuild")
            if not isinstance(build, str) or not WINDOWS_BUILD_RE.match(build):
                continue
            _, _, number, revision = build.split(".")
            for product_id in _list(remedy.get("ProductID", []), "MSRC product ids"):
                family = families.get(str(product_id))
                if family:
                    key = (cve, f"{family}:{number}")
                    if key not in lowest or int(revision) < lowest[key][0]:
                        lowest[key] = (int(revision), build)
    return {(cve, platform, build) for (cve, platform), (_, build) in lowest.items()}


# ---------------------------------------------------------------- storage


def _fetch_row(db: Session, source: str, key: str) -> IntelFetch | None:
    return db.scalar(select(IntelFetch).where(IntelFetch.source == source, IntelFetch.key == key))


def record_fetch(db: Session, source: str, key: str, status: int, now: datetime) -> None:
    row = _fetch_row(db, source, key)
    if row is None:
        db.add(IntelFetch(source=source, key=key, fetched_at=now, status=status))
        db.flush()
    else:
        row.fetched_at, row.status = now, status


def mark_source(db: Session, source: str, succeeded: bool, now: datetime) -> None:
    """Keep the time a feed last worked, for the staleness warning."""
    if succeeded:
        record_fetch(db, exposure.SYNC_SOURCE, source, OK, now)
    elif _fetch_row(db, exposure.SYNC_SOURCE, source) is None:
        # Never worked yet: the warning starts after the usual grace period.
        record_fetch(db, exposure.SYNC_SOURCE, source, OK, now)


def _has_unavailable(db: Session, source: str) -> bool:
    """Lookups still waiting to be retried after the feed failed to answer."""
    return (
        db.scalar(
            select(IntelFetch.id)
            .where(
                IntelFetch.source == source,
                (IntelFetch.status == 0) | (IntelFetch.status == 429) | (IntelFetch.status >= 500),
            )
            .limit(1)
        )
        is not None
    )


def forget_source(db: Session, source: str) -> None:
    db.execute(
        delete(IntelFetch).where(
            IntelFetch.source == exposure.SYNC_SOURCE, IntelFetch.key == source
        )
    )


def mark_changed(db: Session) -> None:
    """Called after new data was committed, so that hosts are checked against it."""
    record_fetch(db, exposure.SYNC_SOURCE, exposure.SYNC_CHANGED, OK, now_utc())
    db.commit()


def replace_fixes(db: Session, condition: tuple, rows: set[tuple[str, str, str, str]]) -> bool:
    """Make the rows matching ``condition`` equal to ``rows``; True when anything differed."""
    columns = (AdvisoryFix.cve, AdvisoryFix.platform, AdvisoryFix.package)
    query = select(*columns, AdvisoryFix.fixed_version).where(*condition)
    if {tuple(row) for row in db.execute(query)} == rows:
        return False
    db.execute(delete(AdvisoryFix).where(*condition))
    db.add_all(
        AdvisoryFix(cve=cve, platform=platform, package=package, fixed_version=fixed)
        for cve, platform, package, fixed in rows
    )
    db.flush()
    return True


# ---------------------------------------------------------------- feeds


def sync_kev(db: Session, client: httpx.Client, now: datetime) -> bool:
    """Replace the catalogue. A broken or shrunken download leaves the stored one alone."""
    entries = parse_kev(fetch_json(client, KEV_URL))
    known = {row.cve: row for row in db.scalars(select(KevEntry))}
    if len(entries) < len(known) / 2:
        raise ValueError(f"KEV shrank from {len(known)} to {len(entries)} entries")
    changed = False
    for cve, fields in entries.items():
        row = known.get(cve)
        if row is None:
            db.add(KevEntry(cve=cve, updated_at=now, **fields))
            changed = True
        elif any(getattr(row, name) != value for name, value in fields.items()):
            for name, value in fields.items():
                setattr(row, name, value)
            row.updated_at = now
            changed = True
    removed = sorted(set(known) - set(entries))
    for cve in removed:
        db.delete(known[cve])
        db.execute(delete(AdvisoryFix).where(AdvisoryFix.cve == cve))
        db.execute(delete(HostExposure).where(HostExposure.cve == cve))
        db.execute(
            delete(IntelFetch).where(
                IntelFetch.source == "osv",
                IntelFetch.key.in_([f"{family}-{cve}" for family in FAMILY_PREFIX]),
            )
        )
    record_fetch(db, exposure.SYNC_SOURCE, exposure.SYNC_KEV, OK, now)
    db.commit()
    return changed or bool(removed)


def _active_systems(db: Session) -> set[str]:
    return set(db.scalars(select(Host.os_id).where(Host.status == HOST_ACTIVE).distinct()))


def _due_lookups(db: Session, families: list[str], now: datetime) -> list[tuple[str, str]]:
    """(family, cve) to ask OSV about: never asked first, newest catalogue entries leading."""
    fetched = {
        row.key: (aware(row.fetched_at), row.status)
        for row in db.scalars(select(IntelFetch).where(IntelFetch.source == "osv"))
    }
    new, due = [], []
    entries = db.execute(
        select(KevEntry.cve, KevEntry.date_added).order_by(
            KevEntry.date_added.desc(), KevEntry.cve.desc()
        )
    )
    for cve, added in entries:
        interval = RECENT_REFRESH if (now.date() - added).days <= RECENT_DAYS else OLD_REFRESH
        for family in families:
            last = fetched.get(f"{family}-{cve}")
            if last is None:
                new.append((family, cve))
            elif now - last[0] >= (interval if last[1] in (OK, NOT_FOUND) else RETRY_AFTER):
                due.append((last[0], family, cve))
    return new + [(family, cve) for _, family, cve in sorted(due)]


def _lookup(client: httpx.Client, family: str, cve: str):
    try:
        data = fetch_json(client, f"{OSV_URL}{family}-{cve}")
        if data is None:
            return NOT_FOUND, set(), None
        return OK, parse_osv(data, family, cve), None
    except FetchError as exc:
        return exc.status, None, exc
    except (ValueError, TypeError) as exc:
        return 400, None, exc


def sync_osv(db: Session, client: httpx.Client, now: datetime) -> tuple[bool, bool, bool]:
    """Return (data changed, lookups still outstanding, the feed pushed back)."""
    families = sorted({OSV_FAMILIES[os_id] for os_id in _active_systems(db) & set(OSV_FAMILIES)})
    if not families:
        forget_source(db, "osv")
        db.commit()
        return False, False, False
    due = _due_lookups(db, families, now)
    db.commit()
    changed = unavailable = False
    with ThreadPoolExecutor(OSV_PARALLEL) as pool:
        for start in range(0, min(len(due), OSV_BATCH), OSV_PARALLEL):
            batch = due[start : start + OSV_PARALLEL]
            results = list(pool.map(lambda item: _lookup(client, *item), batch))
            # One slow answer is retried later; none at all means the feed is unreachable.
            unavailable = all(status == 0 for status, _, _ in results) or any(
                getattr(error, "refused", False) for _, _, error in results
            )
            for (family, cve), (status, rows, error) in zip(batch, results):
                if error is not None:
                    logger.warning("OSV %s-%s: %s", family, cve, error)
                if rows is not None:
                    condition = (
                        AdvisoryFix.cve == cve,
                        AdvisoryFix.platform.like(FAMILY_PREFIX[family] + "%"),
                    )
                    changed |= replace_fixes(db, condition, {(cve, *row) for row in rows})
                record_fetch(db, "osv", f"{family}-{cve}", status, now)
            db.commit()
            if unavailable:
                break
    mark_source(db, "osv", not unavailable and not _has_unavailable(db, "osv"), now)
    db.commit()
    return changed, len(due) > OSV_BATCH, unavailable


def sync_arch(db: Session, client: httpx.Client, now: datetime, settings: Settings) -> bool:
    if "arch" not in _active_systems(db):
        forget_source(db, "arch")
        db.commit()
        return False
    last = _fetch_row(db, "arch", "all")
    newest = db.scalar(select(func.max(KevEntry.updated_at)))
    interval = timedelta(seconds=settings.kev_sync_interval_seconds)
    if last and last.status == OK and now - aware(last.fetched_at) < interval:
        if not newest or aware(newest) <= aware(last.fetched_at):
            return False
    db.commit()
    changed = False
    try:
        found = parse_arch(fetch_json(client, ARCH_URL), exposure.kev_ids(db))
        condition = (AdvisoryFix.platform == "Arch",)
        stored = db.scalar(select(func.count()).select_from(AdvisoryFix).where(*condition))
        if len(found) < stored / 2:
            raise ValueError(f"Arch fixes shrank from {stored} to {len(found)}")
        rows = {(cve, "Arch", package, fixed) for cve, package, fixed in found}
        changed = replace_fixes(db, condition, rows)
        record_fetch(db, "arch", "all", OK, now)
        mark_source(db, "arch", True, now)
    except (FetchError, ValueError, TypeError) as exc:
        logger.warning("Arch security tracker: %s", exc)
        mark_source(db, "arch", False, now)
    db.commit()
    return changed


def msrc_releases(now: datetime) -> list[str]:
    """Release ids, newest first."""
    months = (now.year * 12 + now.month - 1 - back for back in range(MSRC_MONTHS))
    return [f"{value // 12}-{MONTHS[value % 12]}" for value in months]


def sync_msrc(db: Session, client: httpx.Client, now: datetime) -> tuple[bool, bool]:
    """Return (data changed, the feed pushed back)."""
    newest = db.scalar(select(func.max(KevEntry.updated_at)).where(KevEntry.vendor == "Microsoft"))
    if "windows" not in _active_systems(db) or newest is None:
        forget_source(db, "msrc")
        db.commit()
        return False, False
    kev = exposure.kev_ids(db)
    changed = unavailable = False
    failed = False
    for age, release in enumerate(msrc_releases(now)):
        last = _fetch_row(db, "msrc", release)
        if last is not None:
            elapsed = now - aware(last.fetched_at)
            interval = RECENT_REFRESH if age < MSRC_DAILY_MONTHS else OLD_REFRESH
            if last.status not in (OK, NOT_FOUND):
                interval = RETRY_AFTER
            # A new catalogue entry may have been fixed by a release already read.
            if elapsed < interval and aware(newest) <= aware(last.fetched_at):
                continue
        db.commit()
        status = OK
        try:
            data = fetch_json(client, MSRC_URL + release)
            if data is None:
                status = NOT_FOUND
            else:
                # The release id stands in for the package: a later release overrides it.
                rows = {
                    (cve, platform, release, build)
                    for cve, platform, build in parse_msrc(data, kev)
                }
                condition = (
                    AdvisoryFix.platform.like("Windows%"),
                    AdvisoryFix.package == release,
                )
                changed |= replace_fixes(db, condition, rows)
            # Released before the next 23 MB document is parsed.
            data = None
        except FetchError as exc:
            status, failed = exc.status, True
            unavailable = exc.unavailable
            logger.warning("MSRC %s: %s", release, exc)
        except (ValueError, TypeError) as exc:
            status, failed = 400, True
            logger.warning("MSRC %s: %s", release, exc)
        record_fetch(db, "msrc", release, status, now)
        db.commit()
        if unavailable:
            break
    mark_source(db, "msrc", not failed and not _has_unavailable(db, "msrc"), now)
    db.commit()
    return changed, unavailable


def run_cycle(
    db: Session, client: httpx.Client, now: datetime, settings: Settings
) -> tuple[bool, bool]:
    """Fetch what is due. Return (lookups still outstanding, a feed pushed back)."""
    changed = backlog = unavailable = False
    synced = _fetch_row(db, exposure.SYNC_SOURCE, exposure.SYNC_KEV)
    interval = timedelta(seconds=settings.kev_sync_interval_seconds)
    # Half a cycle of slack, or a six hour interval would turn into seven.
    slack = timedelta(seconds=CYCLE_SECONDS / 2)
    if synced is None or now - aware(synced.fetched_at) >= interval - slack:
        try:
            changed = sync_kev(db, client, now)
        except (FetchError, ValueError, TypeError) as exc:
            db.rollback()
            unavailable = getattr(exc, "unavailable", False)
            logger.warning("KEV: %s", exc)
    db.commit()
    if changed:
        mark_changed(db)
    for sync in (sync_osv, sync_arch, sync_msrc):
        try:
            if sync is sync_osv:
                updated, backlog, pushed_back = sync_osv(db, client, now)
            elif sync is sync_arch:
                updated, pushed_back = sync_arch(db, client, now, settings), False
            else:
                updated, pushed_back = sync_msrc(db, client, now)
        except Exception:
            db.rollback()
            logger.exception("advisory step failed: %s", sync.__name__)
            continue
        unavailable |= pushed_back
        if updated:
            mark_changed(db)
    return backlog, unavailable


def run_once(settings: Settings) -> tuple[bool, bool]:
    with SessionLocal() as db, httpx.Client(timeout=TIMEOUT) as client:
        return run_cycle(db, client, datetime.now(timezone.utc), settings)


def run_forever(
    settings: Settings,
    *,
    run_once_func: Callable[[Settings], tuple[bool, bool]] = run_once,
    sleep_func: Callable[[int], None] = time.sleep,
) -> None:
    if not settings.kev_sync_enabled:
        logger.info("KEV_SYNC_ENABLED is false: no vulnerability data is fetched")
    refusals = 0
    while True:
        delay = CYCLE_SECONDS
        if settings.kev_sync_enabled:
            try:
                backlog, unavailable = run_once_func(settings)
                if unavailable:
                    delay = min(BACKLOG_SECONDS * 2**refusals, MAX_BACKOFF_SECONDS)
                    refusals = min(refusals + 1, 10)
                else:
                    refusals = 0
                    if backlog:
                        delay = BACKLOG_SECONDS
            except Exception:
                logger.exception("intel cycle failed")
        sleep_func(delay)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # One line per request would drown the log.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    run_forever(get_settings())


if __name__ == "__main__":
    main()
