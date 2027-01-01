"""Version ordering and matching. The expected orderings were produced by the real tools:
dpkg --compare-versions, apk version -t (apk 3 and apk 2) and pacman's vercmp."""

import pytest

from api.app.services import exposure

DPKG = [
    ("1.0", "1.0", 0),
    ("1:1.0", "2.0", 1),
    ("0:1.0", "1.0", 0),
    ("1.0~rc1", "1.0", -1),
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~~", "1.0~", -1),
    ("1.0a", "1.0+", -1),
    ("1.9", "1.10", -1),
    ("1.09", "1.9", 0),
    ("2.36-9+deb12u9", "2.36-9+deb12u10", -1),
    ("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", 0),
    ("5.2.15-2+b13", "5.2.15-2", 1),
    ("1:4.13+dfsg1-1+deb12u2", "1:4.13.1+dfsg1-0+deb12u1", -1),
    ("6.1.76+1", "6.1.76-1", 1),
    ("6.8.0-51.52~22.04.1", "6.8.0-51.52", -1),
    ("1.0-1-2", "1.0-2", 1),
]
APK = [
    ("1.0", "1.0", 0),
    ("1.0_rc1", "1.0", -1),
    ("1.0_alpha", "1.0_beta", -1),
    ("1.0", "1.0_p1", -1),
    ("1.0_git20240101", "1.0", 1),
    ("9.3_p2-r2", "9.3_p2-r10", -1),
    ("9.6_p1-r1", "9.6-r1", 1),
    ("1.2.5-r3", "1.2.5-r4", -1),
    ("1.0", "1.0.0", -1),
    ("1.0a", "1.0b", -1),
    ("1.10", "1.9", 1),
    ("20260413-r0", "20261020-r0", -1),
]
# Where the two generations of apk disagree.
APK_BY_GENERATION = [("1.06-r2", "1.058-r1", 1, -1), ("2.05-r0", "2.049-r0", 1, -1)]
PACMAN = [
    ("1.0", "1.0", 0),
    ("1.0rc1", "1.0", -1),
    ("1.0", "1.0.a", -1),
    ("1.0", "1.0.1", -1),
    ("1.0alpha", "1.0beta", -1),
    ("1:1.0", "2.0", 1),
    ("1.0-1", "1.0-2", -1),
    ("1.0", "1.0-2", 0),
    ("6.12.1.arch1-1", "6.12.arch1-1", 1),
    ("2.0..1", "2.0.1", 1),
    ("001", "1", 0),
]


@pytest.mark.parametrize(
    "compare,cases",
    [
        (exposure.dpkg_compare, DPKG),
        (exposure.apk_compare, APK),
        (exposure.pacman_compare, PACMAN),
    ],
)
def test_version_ordering(compare, cases):
    for a, b, expected in cases:
        assert compare(a, b) == expected, (a, b)
        assert compare(b, a) == -expected, (b, a)


def test_apk_generations():
    for a, b, current, legacy in APK_BY_GENERATION:
        assert exposure.apk_compare(a, b) == current
        assert exposure.apk_compare(a, b, legacy=True) == legacy


@pytest.mark.parametrize("version", ["", "abc", "1.0a1", "1.0-1", "1.0_foo", "1..0"])
def test_invalid_apk_version(version):
    assert exposure.apk_compare(version, "1.0") is None


def match(updates, fixes, *, os_id="debian", os_version="12", kev=("CVE-2026-1000",), **extra):
    host = {"os_name": None, "kernel": None, "security_updates": 1, **extra}
    return exposure.find_exposures(
        os_id=os_id, os_version=os_version, updates=updates, fixes=fixes, kev=set(kev), **host
    )


def update(current, candidate, name="openssl", **extra):
    return {"name": name, "current": current, "candidate": candidate, "security": True, **extra}


FIX = [("CVE-2026-1000", "openssl", "3.0.2-1")]


@pytest.mark.parametrize(
    "current,candidate,exposed",
    [
        ("3.0.1-1", "3.0.2-1", True),  # the update is exactly the fix
        ("3.0.1-1", "3.0.3-1", True),
        ("3.0.2-1", "3.0.3-1", False),  # already fixed
        ("3.0.1-1", "3.0.1-2", False),  # the pending update does not carry the fix
    ],
)
def test_exposure_boundaries(current, candidate, exposed):
    found, undetermined = match([update(current, candidate)], FIX)
    assert (found == {"CVE-2026-1000": "openssl"}) is exposed
    assert undetermined == 0


def test_only_exploited_cves_count():
    assert match([update("3.0.1-1", "3.0.2-1")], FIX, kev=())[0] == {}


def test_source_package_and_versions():
    # libssl3 is built from openssl, and binaries may be versioned unlike their source.
    item = update(
        "1:3.0.1-1",
        "1:3.0.2-1",
        name="libssl3:amd64",
        source="openssl",
        source_current="3.0.1-1",
        source_candidate="3.0.2-1",
    )
    assert match([item], FIX)[0] == {"CVE-2026-1000": "openssl"}


def test_old_agent_matches_by_name_only():
    assert match([update("3.0.1-1", "3.0.2-1", name="libssl3")], FIX)[0] == {}
    assert match([update("3.0.1-1", "3.0.2-1")], FIX)[0]


def test_any_of_several_fixed_versions():
    fixes = [*FIX, ("CVE-2026-1000", "openssl", "3.5.0-1")]
    assert match([update("3.0.2-1", "3.6.0-1")], fixes)[0]


KERNEL_FIX = [("CVE-2026-1000", "linux", "6.1.76-1")]


def test_debian_signed_kernel_meta_package():
    item = update(
        "6.1.69-1",
        "6.1.76-1",
        name="linux-image-amd64",
        source="linux-signed-amd64",
        source_current="6.1.69+1",
        source_candidate="6.1.76+1",
    )
    assert match([item], KERNEL_FIX)[0] == {"CVE-2026-1000": "linux"}


@pytest.mark.parametrize("meta", ["6.8.0.51.52", "6.8.0-51.52"])
def test_ubuntu_meta_package_is_compared_by_abi(meta):
    fixes = [("CVE-2026-1000", "linux", "6.8.0-51.53")]
    item = update(
        "6.8.0.50.51",
        meta,
        name="linux-image-generic",
        source="linux-meta",
        source_current="6.8.0.50.51",
        source_candidate=meta,
    )
    ubuntu = {"os_id": "ubuntu", "os_version": "24.04"}
    assert match([item], fixes, **ubuntu)[0] == {"CVE-2026-1000": "linux"}
    item.update(source_current=meta)
    assert match([item], fixes, **ubuntu)[0] == {}


def test_ubuntu_meta_of_a_flavour():
    fixes = [("CVE-2026-1000", "linux-hwe-6.8", "6.8.0-51.52~22.04.1")]
    item = update(
        "1",
        "2",
        name="linux-generic-hwe-22.04",
        source="linux-meta-hwe-6.8",
        source_current="6.8.0-40.41~22.04.1",
        source_candidate="6.8.0-51.52~22.04.1",
    )
    assert match([item], fixes, os_id="ubuntu", os_version="22.04")[0]


@pytest.mark.parametrize("name", ["linux-libc-dev", "linux-headers-amd64", "linux-tools-common"])
def test_kernel_side_packages_are_not_the_kernel(name):
    item = update("6.1.69-1", "6.1.76-1", name=name, source="linux")
    assert match([item], KERNEL_FIX)[0] == {}


def test_new_kernel_package_without_current_version():
    item = update(None, "6.1.76-1", name="linux-image-6.1.0-18-amd64", source="linux")
    assert match([item], KERNEL_FIX) == ({}, 0)


def test_uncomparable_version_is_not_exposed():
    item = update("6.8.0", "6.8.1", name="linux-generic", source="linux-meta")
    fixes = [("CVE-2026-1000", "linux", "6.8.0-51.52")]
    assert match([item], fixes, os_id="ubuntu", os_version="24.04") == ({}, 1)


def test_platforms():
    assert exposure.platforms("debian", "12", None, None) == ("Debian:12",)
    assert "Ubuntu:Pro:24.04:LTS" in exposure.platforms("ubuntu", "24.04", None, None)
    assert "Ubuntu:25.10" in exposure.platforms("ubuntu", "25.10", None, None)
    assert exposure.platforms("alpine", "3.20.1", None, None) == ("Alpine:v3.20",)
    assert exposure.platforms("arch", None, None, None) == ("Arch",)
    # Derivatives have their own packages and are not guessed at.
    for derivative in ("raspbian", "linuxmint", "manjaro", None):
        assert exposure.platforms(derivative, "12", None, None) == ()
    assert exposure.platforms("debian", None, None, None) == ()
    server = ("windows", "10.0.26100", "Microsoft Windows Server 2025 Standard", "10.0.26100.1")
    assert exposure.platforms(*server) == ("WindowsServer:26100",)
    client = ("windows", "10.0.26100", "Microsoft Windows 11 Pro", "10.0.26100.1")
    assert exposure.platforms(*client) == ("Windows:26100",)


@pytest.mark.parametrize(
    "ubr,security_updates,exposed",
    [
        (9000, 1, True),
        (9911, 1, False),  # the hotpatch revision already has the fix
        (9974, 1, False),
        (9000, 0, False),  # nothing to install
    ],
)
def test_windows_build(ubr, security_updates, exposed):
    fixes = [
        ("CVE-2026-1000", "2026-Nov", "10.0.26100.9974"),
        ("CVE-2026-1000", "2026-Nov", "10.0.26100.9911"),
        ("CVE-2026-1000", "2026-Nov", "10.0.22631.7711"),
    ]
    found, _ = match(
        [],
        fixes,
        os_id="windows",
        os_version="10.0.26100",
        os_name="Microsoft Windows 11 Pro",
        kernel=f"10.0.26100.{ubr}",
        security_updates=security_updates,
    )
    assert bool(found) is exposed


def test_windows_later_release_supersedes():
    fixes = [
        ("CVE-2026-1000", "2026-Oct", "10.0.19045.100"),
        ("CVE-2026-1000", "2026-Nov", "10.0.19045.200"),
    ]
    found, _ = match(
        [],
        fixes,
        os_id="windows",
        os_name="Microsoft Windows 10 Pro",
        kernel="10.0.19045.150",
    )
    assert found == {"CVE-2026-1000": "windows"}


def test_cves_reported_by_the_host():
    item = update("1", "2", name="curl.x86_64", cves=["CVE-2026-1000", "CVE-2026-2000"])
    assert match([item], [], os_id="almalinux", os_version="9.5")[0] == {
        "CVE-2026-1000": "curl.x86_64"
    }
