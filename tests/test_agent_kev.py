"""What the agent adds so that the tower can tell which updates fix exploited vulnerabilities.
Fixtures are trimmed captures from the real tools."""

from __future__ import annotations

import json

import pytest

from agent import watchtower_agent as wa
from tests.test_agent import Rig, dnf_system, ok
from tests.test_agent_os import apk_rig, use_tool, zypper_rig

DPKG_STATUS = """\
Package: libc6
Status: install ok installed
Source: glibc
Version: 2.36-9+deb12u7

Package: bar
Status: install ok installed
Source: bar-src (1.0-src)
Version: 1.0

Package: linux-image-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.1.115+1)
Version: 6.1.115-1

Package: removed
Status: deinstall ok config-files
Version: 1
"""

APT_SHOW = """\
Package: libc6
Source: glibc
Version: 2.36-9+deb12u9
Description: GNU C Library
 Shared libraries

Package: linux-image-amd64
Source: linux-signed-amd64 (6.1.119+1)
Version: 6.1.119-1

Package: bar
Version: 1.1
"""

APK_INSTALLED = """\
C:Q1abc
P:ca-certificates-bundle
V:20260413-r0
o:ca-certificates

P:musl
V:1.2.5-r3
o:musl
"""

DNF4_CVES = """\
RHSA-2026:100686 Important/Sec. bash-5.2.37-1.fc41.x86_64
CVE-2026-11856   Important/Sec. bash-5.2.37-1.fc41.x86_64
CVE-2026-1965    Moderate/Sec.  vim-data-2:9.1.900-1.fc41.noarch
CVE-2026-3783    Important/Sec. bash-debuginfo
"""

DNF5_ADVISORIES = json.dumps(
    {
        "FEDORA-2026-1": {
            "Title": "bash-5.2.37-1.fc41",
            "Description": "- fix out of bounds read (CVE-2026-80229)",
            "references": [
                {"Id": "2509772", "Type": "bugzilla", "Title": "CVE-2026-8932 bash: bypass"}
            ],
            "collections": {"packages": ["bash-5.2.37-1.fc41.src", "bash-5.2.37-1.fc41.x86_64"]},
        },
        "FEDORA-2026-2": {"Title": "rebase", "references": [], "collections": {"packages": []}},
    }
)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def apt_updates(rig):
    rig.system.overrides["apt-cache show"] = ok(APT_SHOW)
    return {item["name"]: item for item in rig.agent().host.inventory()["updates"]}


def test_apt_reports_source_packages(rig):
    rig.write("/var/lib/dpkg/status", DPKG_STATUS)
    updates = apt_updates(rig)
    assert updates["libc6"]["source"] == "glibc"
    assert updates["libc6"]["source_current"] == "2.36-9+deb12u7"
    assert updates["libc6"]["source_candidate"] == "2.36-9+deb12u9"
    assert updates["linux-image-amd64"]["source_current"] == "6.1.115+1"
    assert updates["linux-image-amd64"]["source_candidate"] == "6.1.119+1"
    # The source version differs from the binary's when stated.
    assert updates["bar"]["source_current"] == "1.0-src"
    # One batched query, not one per package.
    assert len(rig.system.ran("apt-cache show")) == 1


def test_apt_without_a_package_database(rig):
    updates = apt_updates(rig)
    assert "source" not in updates["libc6"]
    assert not rig.system.ran("apt-cache show")


def test_apk_reports_the_origin(rig):
    backend = apk_rig(rig)
    rig.write("/lib/apk/db/installed", APK_INSTALLED)
    sources = {item["name"]: item.get("source") for item in backend.list_updates()}
    assert sources == {
        "apk-tools": None,
        "ca-certificates-bundle": "ca-certificates",
        "musl": "musl",
    }


def cves(host):
    return {item["name"]: item.get("cves") for item in host.inventory()["updates"]}


def test_dnf5_advisories(rig):
    host = dnf_system(rig)
    rig.system.overrides["advisory info"] = ok(DNF5_ADVISORIES)
    assert cves(host) == {
        "bash.x86_64": ["CVE-2026-8932", "CVE-2026-80229"],
        "vim-data.noarch": None,
    }
    assert not rig.system.ran("updateinfo")


def test_dnf4_updateinfo(rig):
    host = dnf_system(rig)
    rig.system.overrides["advisory info"] = wa.CmdResult(1, "No such command: advisory.\n")
    rig.system.overrides["updateinfo"] = ok(DNF4_CVES)
    assert cves(host) == {
        "bash.x86_64": ["CVE-2026-11856"],
        "vim-data.noarch": ["CVE-2026-1965"],
    }


def test_dnf_without_advisory_data_still_reports(rig):
    host = dnf_system(rig)
    rig.system.overrides["advisory info"] = wa.CmdResult(1, "")
    rig.system.overrides["updateinfo"] = wa.CmdResult(1, "Cannot download\n")
    assert cves(host) == {"bash.x86_64": None, "vim-data.noarch": None}


def test_dnf_upgrade_does_not_query_advisories(rig):
    host = dnf_system(rig)
    rig.system.overrides["-y --setopt"] = ok("Complete!\n")
    host.backend().upgrade("security")
    assert not rig.system.ran("advisory")


def test_zypper_patch_cves(rig):
    host = zypper_rig(rig)
    rig.system.overrides["list-patches"] = ok(
        '<stream><update-status><update-list><update kind="patch" name="SLE-1" edition="1" '
        'status="needed" category="security"><issue-list>'
        '<issue type="cve" id="CVE-2023-50782"/><issue type="bugzilla" id="1228647"/>'
        '<issue type="cve" id="nonsense"/></issue-list></update></update-list>'
        "</update-status></stream>"
    )
    assert cves(host)["patch:SLE-1"] == ["CVE-2023-50782"]


def update(name, **extra):
    return {"name": name, "current": "1", "candidate": "2", "security": True, **extra}


def body_of(updates):
    inventory = {"updates": updates, "stale_services": [], "failed_units": [], "reboot_reasons": []}
    body = wa.checkin_body({}, inventory)
    assert len(body) <= wa.MAX_BODY
    return json.loads(body)["inventory"]["updates"]


def test_checkin_carries_the_details():
    item = update("a", source="s" * 400, source_current="1", cves=["CVE-2026-1000"])
    (sent,) = body_of([item])
    assert sent["source"] == "s" * wa.MAX_NAME and sent["source_current"] == "1"
    assert sent["cves"] == ["CVE-2026-1000"] and "source_candidate" not in sent


def test_cve_lists_give_way_before_updates():
    cve_list = ["CVE-2026-%d" % n for n in range(10000, 12000)]
    sent = body_of([update("p%04d" % n, cves=list(cve_list)) for n in range(100)])
    assert len(sent) == 100
    assert 0 < len(sent[0]["cves"]) < len(cve_list)


def test_alpine_without_origin_database(rig):
    use_tool(rig, "/sbin/apk", ID="alpine")
    rig.system.overrides["version -l"] = ok("")
    assert rig.agent().host.inventory()["updates"] == []
