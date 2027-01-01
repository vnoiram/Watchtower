"""Feed fetching with a fake transport. The documents are trimmed captures of the real feeds."""

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.app.config import Settings
from api.app.database import Base
from api.app.models import AdvisoryFix, Host, HostExposure, IntelFetch, KevEntry
from api.app.services import exposure
from worker import intel

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
SETTINGS = Settings(_env_file=None)


def kev_entry(cve, added="2026-12-01", vendor="Linux", **extra):
    return {
        "cveID": cve,
        "vendorProject": vendor,
        "product": "Kernel",
        "vulnerabilityName": "Linux Kernel Use-After-Free Vulnerability",
        "dateAdded": added,
        "dueDate": "2026-12-22",
        "knownRansomwareCampaignUse": "Known",
        **extra,
    }


def kev(*entries):
    return {"title": "CISA Catalog", "count": len(entries), "vulnerabilities": list(entries)}


def osv(cve, family="DEBIAN", platform="Debian:12", fixed="6.1.76-1"):
    return {
        "id": f"{family}-{cve}",
        "upstream": [cve],
        "affected": [
            {
                "package": {"name": "linux", "ecosystem": platform},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ],
            },
            {
                "package": {"name": "linux-fips", "ecosystem": "Ubuntu:Pro:FIPS:22.04:LTS"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            },
        ],
    }


MSRC = {
    "ProductTree": {
        "FullProductName": [
            {"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
            {"ProductID": "2", "Value": "Windows Server 2025"},
            {"ProductID": "3", "Value": ".NET 8.0 installed on Windows"},
        ]
    },
    "Vulnerability": [
        {
            "CVE": "CVE-2026-1000",
            "Remediations": [
                {"FixedBuild": "10.0.26100.9974", "ProductID": ["1", "3"]},
                {"FixedBuild": "10.0.26100.9911", "ProductID": ["1"]},
                {"FixedBuild": "10.0.26100.33822", "ProductID": ["2"]},
                {"FixedBuild": "8.0.134", "ProductID": ["3"]},
                {"ProductID": ["2"]},
            ],
        }
    ],
}


class Feeds:
    def __init__(self):
        self.documents = {intel.KEV_URL: kev(kev_entry("CVE-2026-1000"))}
        self.requests = []

    def handler(self, request):
        url = str(request.url)
        self.requests.append(url)
        assert request.headers["user-agent"] == "watchtower"
        answer = self.documents.get(url)
        if answer is None:
            return httpx.Response(404, json={"code": 5})
        if isinstance(answer, httpx.Response):
            return answer
        return httpx.Response(200, content=json.dumps(answer).encode())

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self.handler))


@pytest.fixture
def db():
    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)() as session:
        yield session


@pytest.fixture
def feeds():
    return Feeds()


def add_host(db, name, os_id):
    db.add(Host(machine_id=name, hostname=name, host_group="g", credential_hash=name, os_id=os_id))
    db.commit()


def cycle(db, feeds, now=NOW):
    with feeds.client() as client:
        return intel.run_cycle(db, client, now, SETTINGS)


def fixes(db):
    return sorted(
        (row.cve, row.platform, row.package, row.fixed_version)
        for row in db.scalars(select(AdvisoryFix))
    )


def source(db, key):
    return db.scalar(select(IntelFetch).where(IntelFetch.source == "sync", IntelFetch.key == key))


def test_only_systems_in_use_are_asked(db, feeds):
    assert cycle(db, feeds) == (False, False)
    assert feeds.requests == [intel.KEV_URL]
    add_host(db, "a", "debian")
    add_host(db, "b", "fedora")
    feeds.documents[intel.OSV_URL + "DEBIAN-CVE-2026-1000"] = osv("CVE-2026-1000")
    cycle(db, feeds)
    assert feeds.requests[1:] == [intel.OSV_URL + "DEBIAN-CVE-2026-1000"]
    assert fixes(db) == [("CVE-2026-1000", "Debian:12", "linux", "6.1.76-1")]
    assert exposure.data_changed_at(db) is not None


def test_recent_entries_are_asked_daily_and_old_ones_monthly(db, feeds):
    add_host(db, "a", "debian")
    feeds.documents[intel.KEV_URL] = kev(
        kev_entry("CVE-2026-1000"), kev_entry("CVE-2021-2000", added="2022-01-01")
    )
    cycle(db, feeds)

    def asked():
        return [u.rsplit("/", 1)[1] for u in feeds.requests if u.startswith(intel.OSV_URL)]

    assert asked() == ["DEBIAN-CVE-2026-1000", "DEBIAN-CVE-2021-2000"]
    feeds.requests.clear()
    cycle(db, feeds, NOW + timedelta(hours=2))
    assert asked() == []
    cycle(db, feeds, NOW + timedelta(days=1))
    assert asked() == ["DEBIAN-CVE-2026-1000"]
    feeds.requests.clear()
    cycle(db, feeds, NOW + timedelta(days=31))
    assert sorted(asked()) == ["DEBIAN-CVE-2021-2000", "DEBIAN-CVE-2026-1000"]


def test_batches_leave_a_backlog(db, feeds, monkeypatch):
    monkeypatch.setattr(intel, "OSV_BATCH", 4)
    add_host(db, "a", "debian")
    feeds.documents[intel.KEV_URL] = kev(*(kev_entry(f"CVE-2026-{n}") for n in range(1000, 1006)))
    assert cycle(db, feeds) == (True, False)
    assert cycle(db, feeds, NOW + timedelta(minutes=10)) == (False, False)
    assert len([u for u in feeds.requests if u.startswith(intel.OSV_URL)]) == 6


@pytest.mark.parametrize("status", [429, 503])
def test_throttling_stops_the_batch_and_keeps_data(db, feeds, status, monkeypatch):
    monkeypatch.setattr(intel, "OSV_PARALLEL", 1)
    add_host(db, "a", "debian")
    feeds.documents[intel.KEV_URL] = kev(kev_entry("CVE-2026-1001"), kev_entry("CVE-2026-1000"))
    feeds.documents[intel.OSV_URL + "DEBIAN-CVE-2026-1000"] = osv("CVE-2026-1000")
    cycle(db, feeds)
    feeds.documents[intel.OSV_URL + "DEBIAN-CVE-2026-1000"] = httpx.Response(status)
    feeds.requests.clear()
    assert cycle(db, feeds, NOW + timedelta(days=1))[1] is True
    assert feeds.requests[-1].endswith("1000") and len(feeds.requests) == 2  # KEV, then stop
    assert fixes(db)[0][0] == "CVE-2026-1000"
    # The failing one waits an hour and does not hold up the other.
    feeds.requests.clear()
    assert cycle(db, feeds, NOW + timedelta(days=1, minutes=10))[1] is False
    assert [u.rsplit("/", 1)[1] for u in feeds.requests] == ["DEBIAN-CVE-2026-1001"]


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(500),
        httpx.Response(200, content=b"<html>"),
        httpx.Response(200, content=b"[" * 100_000),
        httpx.Response(200, json={"vulnerabilities": []}),
        httpx.Response(200, json={"vulnerabilities": [{"cveID": "nonsense"}]}),
        httpx.Response(200, json=kev(kev_entry("CVE-2026-1", added="yesterday"))),
    ],
)
def test_broken_catalogue_keeps_the_stored_one(db, feeds, answer):
    cycle(db, feeds)
    feeds.documents[intel.KEV_URL] = answer
    cycle(db, feeds, NOW + timedelta(days=1))
    assert [row.cve for row in db.scalars(select(KevEntry))] == ["CVE-2026-1000"]
    assert exposure.intel_status(db, NOW + timedelta(days=1), intel.aware, True)["stale"] is False
    assert exposure.intel_status(db, NOW + timedelta(days=3), intel.aware, True)["stale"] is True


def test_shrunken_catalogue_is_rejected_and_removals_clean_up(db, feeds):
    add_host(db, "a", "debian")
    four = [kev_entry(f"CVE-2026-{n}") for n in range(1000, 1004)]
    feeds.documents[intel.KEV_URL] = kev(*four)
    feeds.documents[intel.OSV_URL + "DEBIAN-CVE-2026-1003"] = osv("CVE-2026-1003")
    cycle(db, feeds)
    feeds.documents[intel.KEV_URL] = kev(four[0])
    cycle(db, feeds, NOW + timedelta(days=1))
    assert len(db.scalars(select(KevEntry)).all()) == 4
    host = db.scalar(select(Host))
    db.add(HostExposure(host_id=host.id, cve="CVE-2026-1003", package="linux", first_seen_at=NOW))
    db.commit()
    feeds.documents[intel.KEV_URL] = kev(*four[:3])
    cycle(db, feeds, NOW + timedelta(days=2))
    assert len(db.scalars(select(KevEntry)).all()) == 3
    assert fixes(db) == [] and db.scalars(select(HostExposure)).all() == []


def test_missing_and_invalid_records(db, feeds):
    add_host(db, "a", "debian")
    url = intel.OSV_URL + "DEBIAN-CVE-2026-1000"
    feeds.documents[url] = osv("CVE-2026-1000")
    cycle(db, feeds)
    # A document that is not what was asked for changes nothing.
    feeds.documents[url] = osv("CVE-2026-9999")
    cycle(db, feeds, NOW + timedelta(days=1))
    assert len(fixes(db)) == 1
    del feeds.documents[url]
    cycle(db, feeds, NOW + timedelta(days=2))
    assert fixes(db) == []


def test_oversized_response(feeds, monkeypatch):
    monkeypatch.setattr(intel, "MAX_RESPONSE", 100)
    with feeds.client() as client, pytest.raises(intel.FetchError, match="too large"):
        intel.fetch_json(client, intel.KEV_URL)


@pytest.mark.parametrize(
    "location", ["https://evil.example.com/x", "http://www.cisa.gov/x", intel.KEV_URL]
)
def test_redirects_stay_on_the_feed(feeds, location):
    feeds.documents[intel.KEV_URL] = httpx.Response(302, headers={"location": location})
    with feeds.client() as client, pytest.raises(intel.FetchError, match="redirect"):
        intel.fetch_json(client, intel.KEV_URL)
    assert all(url == intel.KEV_URL for url in feeds.requests)


def test_redirect_on_the_same_host(feeds):
    feeds.documents[intel.KEV_URL] = httpx.Response(302, headers={"location": "/moved"})
    feeds.documents["https://www.cisa.gov/moved"] = {"ok": 1}
    with feeds.client() as client:
        assert intel.fetch_json(client, intel.KEV_URL) == {"ok": 1}


def test_arch_tracker(db, feeds):
    add_host(db, "a", "arch")
    feeds.documents[intel.ARCH_URL] = [
        {"packages": ["linux", "linux-lts"], "status": "Fixed", "fixed": "6.7.2-1",
         "issues": ["CVE-2026-1000", "CVE-2026-5"]},
        {"packages": ["vim"], "status": "Vulnerable", "fixed": None, "issues": ["CVE-2026-1000"]},
    ]  # fmt: skip
    cycle(db, feeds)
    expected = [
        ("CVE-2026-1000", "Arch", "linux", "6.7.2-1"),
        ("CVE-2026-1000", "Arch", "linux-lts", "6.7.2-1"),
    ]
    assert fixes(db) == expected
    feeds.documents[intel.ARCH_URL] = []
    cycle(db, feeds, NOW + timedelta(days=1))
    assert fixes(db) == expected


def test_msrc_releases(db, feeds):
    add_host(db, "a", "windows")
    feeds.documents[intel.KEV_URL] = kev(kev_entry("CVE-2026-1000", vendor="Microsoft"))
    feeds.documents[intel.MSRC_URL + "2026-Nov"] = MSRC
    cycle(db, feeds)
    asked = [u.rsplit("/", 1)[1] for u in feeds.requests if u.startswith(intel.MSRC_URL)]
    assert asked[:3] == ["2026-Dec", "2026-Nov", "2026-Oct"] and asked[-1] == "2025-Dec"
    assert len(asked) == 13
    assert fixes(db) == [
        ("CVE-2026-1000", "Windows:26100", "2026-Nov", "10.0.26100.9911"),
        ("CVE-2026-1000", "WindowsServer:26100", "2026-Nov", "10.0.26100.33822"),
    ]
    feeds.requests.clear()
    cycle(db, feeds, NOW + timedelta(days=1))
    assert [u.rsplit("/", 1)[1] for u in feeds.requests if "msrc" in u] == [
        "2026-Dec",
        "2026-Nov",
    ]
    # A new catalogue entry may have been fixed by any release already read.
    feeds.documents[intel.KEV_URL] = kev(
        kev_entry("CVE-2026-1000", vendor="Microsoft"),
        kev_entry("CVE-2026-1001", vendor="Microsoft"),
    )
    feeds.requests.clear()
    cycle(db, feeds, NOW + timedelta(days=1, hours=7))
    assert len([u for u in feeds.requests if "msrc" in u]) == 13


def test_broken_release_keeps_rows_and_turns_stale(db, feeds):
    add_host(db, "a", "windows")
    feeds.documents[intel.KEV_URL] = kev(kev_entry("CVE-2026-1000", vendor="Microsoft"))
    feeds.documents[intel.MSRC_URL + "2026-Nov"] = MSRC
    cycle(db, feeds)
    feeds.documents[intel.MSRC_URL + "2026-Nov"] = {"ProductTree": {}, "Vulnerability": []}
    for day in (1, 2, 3):
        cycle(db, feeds, NOW + timedelta(days=day))
    assert len(fixes(db)) == 2
    assert exposure.intel_status(db, NOW + timedelta(days=3), intel.aware, True)["stale"] is True


def test_disabled_sync_fetches_nothing():
    calls, sleeps = [], []

    def sleep(seconds):
        sleeps.append(seconds)
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        intel.run_forever(
            Settings(_env_file=None, kev_sync_enabled=False),
            run_once_func=calls.append,
            sleep_func=sleep,
        )
    assert calls == [] and sleeps == [intel.CYCLE_SECONDS]


def test_backoff_grows_while_a_feed_refuses():
    results = iter([(True, False), (False, True), (False, True), (False, False)])
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 4:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        intel.run_forever(SETTINGS, run_once_func=lambda _: next(results), sleep_func=sleep)
    assert sleeps == [600, 600, 1200, 3600]


def test_interval_has_a_floor():
    with pytest.raises(ValueError):
        Settings(_env_file=None, kev_sync_interval_seconds=60)


def test_one_timeout_does_not_stop_the_batch(db, feeds):
    add_host(db, "a", "debian")
    feeds.documents[intel.KEV_URL] = kev(kev_entry("CVE-2026-1001"), kev_entry("CVE-2026-1000"))
    slow = intel.OSV_URL + "DEBIAN-CVE-2026-1001"

    def handler(request):
        if str(request.url) == slow:
            raise httpx.ReadTimeout("slow", request=request)
        return feeds.handler(request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert intel.run_cycle(db, client, NOW, SETTINGS) == (False, False)
    rows = db.scalars(select(IntelFetch).where(IntelFetch.source == "osv"))
    statuses = {row.key: row.status for row in rows}
    assert statuses == {"DEBIAN-CVE-2026-1000": 404, "DEBIAN-CVE-2026-1001": 0}
