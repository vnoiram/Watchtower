"""Which pending updates of a host fix a vulnerability that is known to be exploited (CISA KEV).

The advisory data comes from worker/intel.py. Anything that cannot be decided counts as not
exposed: this only decides what is urgent, ordinary patching does not depend on it.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Collection, Iterable
from datetime import datetime, timedelta
from functools import partial

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from api.app.models import AdvisoryFix, Host, HostExposure, IntelFetch, KevEntry

logger = logging.getLogger("watchtower.exposure")

# intel_fetches rows with this source say when a feed last worked and when data last changed.
SYNC_SOURCE = "sync"
SYNC_KEV = "kev"
SYNC_CHANGED = "changed"
STALE_AFTER = timedelta(hours=48)
WINDOWS_PACKAGE = "windows"

# ---------------------------------------------------------------- version comparison


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


def _dpkg_order(text: str, index: int) -> int:
    if index >= len(text) or text[index].isdigit():
        return 0
    char = text[index]
    if char == "~":
        return -1
    return ord(char) if char.isascii() and char.isalpha() else ord(char) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            difference = _dpkg_order(a, i) - _dpkg_order(b, j)
            if difference:
                return _sign(difference)
            i += 1
            j += 1
        start_i, start_j = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        difference = int(a[start_i:i] or 0) - int(b[start_j:j] or 0)
        if difference:
            return _sign(difference)
    return 0


def _dpkg_split(version: str) -> tuple[int, str, str]:
    epoch, colon, rest = version.partition(":")
    if not colon or not epoch.isdigit():
        epoch, rest = "0", version
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    epoch_a, upstream_a, revision_a = _dpkg_split(a)
    epoch_b, upstream_b, revision_b = _dpkg_split(b)
    return (
        _sign(epoch_a - epoch_b)
        or _dpkg_part(upstream_a, upstream_b)
        or _dpkg_part(revision_a, revision_b)
    )


# Token kinds in apk's order: when one version ends early, the smaller kind is the newer one.
_APK_FIRST, _APK_DIGIT, _APK_LETTER, _APK_SUFFIX, _APK_SUFFIX_NO = range(5)
_APK_HASH, _APK_REVISION, _APK_END = range(5, 8)
_APK_SUFFIXES = {
    "alpha": 1,
    "beta": 2,
    "pre": 3,
    "rc": 4,
    "cvs": 6,
    "svn": 7,
    "git": 8,
    "hg": 9,
    "p": 10,
}
_APK_RELEASE = 5  # suffixes below this are pre-releases
_APK_TOKEN_RE = re.compile(
    r"(?P<letter>[a-z])|(?P<dot>\.)?(?P<digits>[0-9]+)|_(?P<suffix>[a-z]+)"
    r"|~(?P<hash>[0-9a-f]+)|-r(?P<revision>[0-9]+)"
)


def _apk_tokens(version: str) -> list[tuple[int, str]] | None:
    first = re.match(r"[0-9]+", version)
    if not first:
        return None
    tokens = [(_APK_FIRST, first.group())]
    position, kind = first.end(), _APK_FIRST
    while position < len(version):
        match = _APK_TOKEN_RE.match(version, position)
        if not match:
            return None
        group = match.lastgroup
        value = match.group(group)
        if group == "letter" and kind <= _APK_DIGIT:
            kind = _APK_LETTER
        elif group == "digits" and kind <= _APK_DIGIT:
            kind = _APK_DIGIT
        elif group == "digits" and kind == _APK_SUFFIX and not match.group("dot"):
            kind = _APK_SUFFIX_NO
        elif group == "suffix" and kind <= _APK_SUFFIX_NO and value in _APK_SUFFIXES:
            kind = _APK_SUFFIX
        elif group == "hash" and kind < _APK_HASH:
            kind = _APK_HASH
        elif group == "revision" and kind < _APK_REVISION:
            kind = _APK_REVISION
        else:
            return None
        tokens.append((kind, value))
        position = match.end()
    tokens.append((_APK_END, ""))
    return tokens


def _apk_value(kind: int, text: str, other: str, legacy: bool):
    if kind == _APK_SUFFIX:
        return _APK_SUFFIXES[text]
    if kind in (_APK_LETTER, _APK_HASH):
        return text
    # A leading zero turns a later component into a fraction. apk 3 compares those as text,
    # apk 2 by the number of zeros first.
    if kind == _APK_DIGIT and legacy:
        if text.startswith("0"):
            return (1 - (len(text) - len(text.lstrip("0"))), int(text))
        return (int(text),)
    if kind == _APK_DIGIT and (text.startswith("0") or other.startswith("0")):
        return text
    return int(text)


def apk_compare(a: str, b: str, legacy: bool = False) -> int | None:
    """-1, 0, 1, or None when either is not a valid apk version.

    ``legacy`` selects the ordering of apk 2, which Alpine used before 3.23.
    """
    tokens_a, tokens_b = _apk_tokens(a), _apk_tokens(b)
    if tokens_a is None or tokens_b is None:
        return None
    for (kind_a, text_a), (kind_b, text_b) in zip(tokens_a, tokens_b):
        if kind_a != kind_b or kind_a == _APK_END:
            break
        left = _apk_value(kind_a, text_a, text_b, legacy)
        right = _apk_value(kind_b, text_b, text_a, legacy)
        if left != right:
            return -1 if left < right else 1
    if kind_a == kind_b:
        return 0
    if kind_a == _APK_SUFFIX and _APK_SUFFIXES[text_a] < _APK_RELEASE:
        return -1
    if kind_b == _APK_SUFFIX and _APK_SUFFIXES[text_b] < _APK_RELEASE:
        return 1
    return -1 if kind_a > kind_b else 1


_SEGMENT_RE = re.compile(r"([^A-Za-z0-9]*)([0-9]+|[A-Za-z]+)?")


def _rpm_compare(a: str, b: str) -> int:
    """The segment comparison of pacman's vercmp."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) and j < len(b):
        left, right = _SEGMENT_RE.match(a, i), _SEGMENT_RE.match(b, j)
        if not left.group(2) or not right.group(2):
            i, j = left.end(1), right.end(1)
            break
        if len(left.group(1)) != len(right.group(1)):
            return -1 if len(left.group(1)) < len(right.group(1)) else 1
        one, two = left.group(2), right.group(2)
        if one.isdigit() != two.isdigit():
            return 1 if one.isdigit() else -1
        if one.isdigit():
            one, two = int(one), int(two)
        if one != two:
            return -1 if one < two else 1
        i, j = left.end(), right.end()
    rest_a, rest_b = a[i:], b[j:]
    if not rest_a and not rest_b:
        return 0
    # A trailing word marks a pre-release ("1.0rc" < "1.0"), anything else a later version.
    if (not rest_a and not rest_b[:1].isalpha()) or rest_a[:1].isalpha():
        return -1
    return 1


def _pacman_split(version: str) -> tuple[str, str, str | None]:
    match = re.match(r"([0-9]*):(.*)\Z", version, re.DOTALL)
    epoch, rest = (match.group(1) or "0", match.group(2)) if match else ("0", version)
    upstream, dash, release = rest.rpartition("-")
    return (epoch, upstream, release) if dash else (epoch, rest, None)


def pacman_compare(a: str, b: str) -> int:
    epoch_a, upstream_a, release_a = _pacman_split(a)
    epoch_b, upstream_b, release_b = _pacman_split(b)
    result = _rpm_compare(epoch_a, epoch_b) or _rpm_compare(upstream_a, upstream_b)
    if result or release_a is None or release_b is None:
        return result
    return _rpm_compare(release_a, release_b)


COMPARATORS = {
    "debian": dpkg_compare,
    "ubuntu": dpkg_compare,
    "alpine": apk_compare,
    "arch": pacman_compare,
}

# ---------------------------------------------------------------- matching

_WINDOWS_BUILD_RE = re.compile(r"10\.0\.(\d{5})\.(\d{1,9})\Z")
# Binaries built from the kernel source that are not the running kernel.
_NOT_A_KERNEL_RE = re.compile(
    r"linux-(libc-dev|headers|tools|cloud-tools|doc|source|kbuild|perf|compiler|buildinfo|"
    r"lib-rust|support)"
)
_KERNEL_ABI_RE = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)[.-]([0-9]+)")


def platforms(
    os_id: str | None, os_version: str | None, os_name: str | None, kernel: str | None
) -> tuple[str, ...]:
    """Advisory platforms that apply to a host. Derivatives are deliberately not guessed."""
    version = os_version or ""
    if os_id == "debian":
        match = re.match(r"[0-9]+", version)
        return (f"Debian:{match.group()}",) if match else ()
    if os_id == "ubuntu" and re.match(r"[0-9]{2}\.[0-9]{2}\Z", version):
        return tuple(f"Ubuntu:{pro}{version}{lts}" for pro in ("", "Pro:") for lts in ("", ":LTS"))
    if os_id == "alpine":
        match = re.match(r"[0-9]+\.[0-9]+", version)
        return (f"Alpine:v{match.group()}",) if match else ()
    if os_id == "arch":
        return ("Arch",)
    if os_id == "windows" and os_name:
        match = _WINDOWS_BUILD_RE.match(kernel or "")
        if match:
            # Client and server editions share build numbers but not revision numbers.
            family = "WindowsServer" if "server" in os_name.lower() else "Windows"
            return (f"{family}:{match.group(1)}",)
    return ()


def _kernel_abi(version: str) -> str | None:
    match = _KERNEL_ABI_RE.match(version)
    return f"{match.group(1)}-{match.group(2)}" if match else None


def _target(os_id: str, update: dict) -> tuple[str, str | None, str | None, bool] | None:
    """(advisory package, installed, candidate, compare by kernel ABI only) for one update.

    Agents that report no source package are matched by binary name, which finds less.
    """
    name = str(update.get("name") or "").split(":")[0]
    source = update.get("source") or name
    current = update.get("source_current") or update.get("current")
    candidate = update.get("source_candidate") or update.get("candidate")
    abi_only = False
    if os_id == "debian" and source.startswith("linux-signed-"):
        # linux-signed-amd64 6.1.76+1 is built from linux 6.1.76-1.
        source = "linux"
        current, candidate = (
            value and re.sub(r"\+(?=[0-9]+(?:\Z|~|\+))", "-", value, count=1)
            for value in (current, candidate)
        )
    elif os_id == "ubuntu" and source.startswith("linux-signed"):
        source = "linux" + source[len("linux-signed") :]
    elif os_id == "ubuntu" and source.startswith("linux-meta"):
        # Meta packages (6.8.0.51.52) share only the ABI (6.8.0-51) with the kernel version.
        source = "linux" + source[len("linux-meta") :]
        abi_only = True
    if (source == "linux" or source.startswith("linux-")) and _NOT_A_KERNEL_RE.match(name):
        return None
    return source, current, candidate, abi_only


def find_exposures(
    *,
    os_id: str | None,
    os_version: str | None,
    os_name: str | None,
    kernel: str | None,
    security_updates: int,
    updates: Iterable[dict],
    fixes: Iterable[tuple[str, str, str]],
    kev: Collection[str],
) -> tuple[dict[str, str], int]:
    """Map exploited CVE -> package with a pending fix, and count what could not be compared.

    ``fixes`` are (cve, package, fixed version) rows of the host's platforms. For Windows the
    package is the monthly release that names the fixed build.
    """
    updates = sorted(updates, key=lambda item: str(item.get("name")))
    exposed: dict[str, str] = {}
    undetermined = 0
    # dnf and zypper name the CVEs of an update themselves.
    for update in updates:
        for cve in update.get("cves") or ():
            if cve in kev:
                exposed.setdefault(cve, str(update.get("name")))

    if os_id == "windows":
        match = _WINDOWS_BUILD_RE.match(kernel or "")
        if not match or security_updates <= 0:
            return exposed, undetermined
        # Within one release the lowest revision (a hotpatch) already contains the fix; a later
        # release that names the CVE again supersedes the earlier one.
        releases: dict[tuple[str, str], int] = {}
        for cve, release, fixed in fixes:
            build = _WINDOWS_BUILD_RE.match(fixed)
            if not build or build.group(1) != match.group(1) or cve not in kev:
                continue
            revision = int(build.group(2))
            releases[cve, release] = min(revision, releases.get((cve, release), revision))
        for (cve, _), revision in releases.items():
            if int(match.group(2)) < revision:
                exposed[cve] = WINDOWS_PACKAGE
        return exposed, undetermined

    compare = COMPARATORS.get(os_id or "")
    wanted = platforms(os_id, os_version, os_name, kernel)
    if compare is None or not wanted:
        return exposed, undetermined
    if os_id == "alpine":
        release = tuple(int(part) for part in wanted[0].removeprefix("Alpine:v").split("."))
        compare = partial(apk_compare, legacy=release < (3, 23))
    by_package: dict[str, list[tuple[str, str]]] = {}
    for cve, package, fixed in fixes:
        if cve in kev:
            by_package.setdefault(package, []).append((cve, fixed))
    for update in updates:
        target = _target(os_id, update)
        if target is None:
            continue
        package, current, candidate, abi_only = target
        for cve, fixed in by_package.get(package, ()):
            # A newly installed package has no current version; its meta package decides.
            if not current or not candidate:
                break
            versions = (current, fixed, candidate)
            if abi_only:
                versions = tuple(_kernel_abi(value) for value in versions)
            if None in versions:
                undetermined += 1
                continue
            have, need, offered = versions
            older, reachable = compare(have, need), compare(need, offered)
            if older is None or reachable is None:
                undetermined += 1
            elif older < 0 and reachable <= 0:
                exposed.setdefault(cve, package)
    return exposed, undetermined


# ---------------------------------------------------------------- database


def kev_ids(db: Session) -> set[str]:
    return set(db.scalars(select(KevEntry.cve)))


def data_changed_at(db: Session) -> datetime | None:
    return db.scalar(
        select(IntelFetch.fetched_at).where(
            IntelFetch.source == SYNC_SOURCE, IntelFetch.key == SYNC_CHANGED
        )
    )


def intel_status(db: Session, now: datetime, aware, enabled: bool) -> dict:
    rows = {
        key: aware(fetched_at)
        for key, fetched_at in db.execute(
            select(IntelFetch.key, IntelFetch.fetched_at).where(
                IntelFetch.source == SYNC_SOURCE,
                IntelFetch.key != SYNC_CHANGED,
                IntelFetch.status == 200,
            )
        )
    }
    return {
        "last_synced_at": rows.get(SYNC_KEV),
        "kev_entries": db.scalar(select(func.count()).select_from(KevEntry)),
        "kev_sync_enabled": enabled,
        # A feed that has worked before and stopped is as misleading as no KEV data at all.
        "stale": enabled
        and (SYNC_KEV not in rows or any(now - at > STALE_AFTER for at in rows.values())),
    }


def _fixes(db: Session, host: Host, updates: list[dict]) -> list[tuple[str, str, str]]:
    wanted = platforms(host.os_id, host.os_version, host.os_name, host.kernel)
    if not wanted:
        return []
    query = select(AdvisoryFix.cve, AdvisoryFix.package, AdvisoryFix.fixed_version).where(
        AdvisoryFix.platform.in_(wanted)
    )
    if host.os_id == "windows":
        return [tuple(row) for row in db.execute(query)]
    targets = (_target(host.os_id, update) for update in updates)
    names = sorted({target[0] for target in targets if target})
    rows = []
    for start in range(0, len(names), 500):
        rows += db.execute(query.where(AdvisoryFix.package.in_(names[start : start + 500])))
    return [tuple(row) for row in rows]


def refresh_host(db: Session, host: Host, now: datetime, kev: set[str]) -> None:
    """Recompute the exposures of a host that the caller holds locked."""
    updates = (host.inventory or {}).get("updates") or []
    found, undetermined = find_exposures(
        os_id=host.os_id,
        os_version=host.os_version,
        os_name=host.os_name,
        kernel=host.kernel,
        security_updates=host.security_updates,
        updates=updates,
        fixes=_fixes(db, host, updates),
        kev=kev,
    )
    if undetermined:
        logger.warning("host %s: %d version(s) could not be compared", host.id, undetermined)
    known = {
        row.cve: row
        for row in db.scalars(select(HostExposure).where(HostExposure.host_id == host.id))
    }
    gone = [row.id for cve, row in known.items() if cve not in found]
    if gone:
        db.execute(delete(HostExposure).where(HostExposure.id.in_(gone)))
    for cve, package in found.items():
        if cve in known:
            known[cve].package = package[:255]
        else:
            db.add(HostExposure(host_id=host.id, cve=cve, package=package[:255], first_seen_at=now))
    host.kev_count = len(found)
