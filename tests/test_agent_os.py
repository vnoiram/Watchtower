"""zypper, pacman, apk and OpenRC support. Fixtures are trimmed captures from the real tools."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
from pathlib import Path

import pytest

from agent import watchtower_agent as wa
from tests.test_agent import CREDENTIAL, MAPS_STALE, Rig, Uname, ok, task

ZYPPER_LIST_UPDATES = """<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<message type="warning">Repository &apos;Main Update Repository&apos; metadata expired.</message>
<update-status version="0.6">
<update-list>
<update kind="package" name="curl" edition="8.14.1-150600.4.40.1" arch="x86_64" \
edition-old="8.6.0-150600.2.2"><summary>A Tool</summary><description>text
</description><license/><source url="http://example.com/sle/" alias="repo-sle-update"/></update>
<update kind="package" name="libz1" edition="1.2.13-150500.4.6.1" arch="x86_64" \
edition-old="1.2.13-150500.4.3.1"><summary>zlib</summary></update>
</update-list>
</update-status>
</stream>
"""

ZYPPER_LIST_PATCHES = """<?xml version='1.0'?>
<stream>
<update-status version="0.6">
<update-list>
<update kind="patch" name="openSUSE-SLE-15.6-2024-2290" edition="1" arch="noarch" \
status="needed" category="security" severity="low" interactive="false"><summary>libxml2</summary>
</update>
<update kind="patch" name="openSUSE-SLE-15.6-2025-1291" edition="1" arch="noarch" \
status="needed" category="recommended" severity="moderate"><summary>tz</summary></update>
</update-list>
</update-status>
</stream>
"""

ZYPPER_DUP_DRY_RUN = """<?xml version='1.0'?>
<stream>
<message type="info">Computing distribution upgrade...</message>
<install-summary download-size="3207923" packages-to-change="4" need-reboot="0">
<to-upgrade>
<solvable type="package" name="curl" edition="8.23.0-3.2" arch="x86_64" edition-old="8.23.0-3.1"/>
<solvable type="package" name="libz1" edition="1.3.1-3.4" arch="x86_64" edition-old="1.3.1-3.3"/>
</to-upgrade>
<to-install>
<solvable type="package" name="krb5" edition="1.22.4-1.1" arch="x86_64"/>
</to-install>
<to-remove>
<solvable type="package" name="libcurl-mini4" edition="8.23.0-3.1" arch="x86_64"/>
</to-remove>
</install-summary>
</stream>
"""

PACMAN_QU = """archlinux-keyring 20260909-1 -> 20261204-1
audit 4.2.1-1 -> 4.2.2-1
linux 6.17.1.arch1-1 -> 6.18.0.arch1-1 [ignored]
"""

APK_VERSION = """Installed:                                Available:
apk-tools-2.14.4-r1                     < 2.14.15-r0 
ca-certificates-bundle-20260413-r0      < 20261020-r0 
musl-1.2.5-r3                           < 1.2.5-r4 
"""

RC_STATUS_INI = """[sysinit]
devfs =  started 
[boot]
modules =  started 
[default]
dies =  crashed 
plain =  started 
nostart =  stopped 
sup =  started 00:00:04 (0)
watchtower-agent =  stopped 
"""


def os_release(rig, **fields):
    rig.write("/etc/os-release", "".join('%s="%s"\n' % item for item in fields.items()))


def use_tool(rig, path, **release):
    os.unlink(rig.paths("/usr/bin/apt-get"))
    rig.write(path, "")
    os_release(rig, **release)


def make_openrc(rig):
    os.rmdir(rig.paths("/run/systemd/system"))
    rig.write("/run/openrc/softlevel", "default\n")
    rig.system.overrides["rc-status -C -f ini"] = ok(RC_STATUS_INI)
    rig.system.overrides["rc-status -C --crashed"] = ok("dies\n")
    rig.system.overrides["rc-status -r"] = ok("default\n")


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


# ---------------------------------------------------------------- choosing a backend


@pytest.mark.parametrize(
    "release,expected",
    [
        ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, "zypper"),
        ({"ID": "sles", "ID_LIKE": "suse"}, "zypper"),
        ({"ID": "manjaro", "ID_LIKE": "arch"}, "pacman"),
        ({"ID": "alpine"}, "apk"),
        ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, "apt"),
        ({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}, "dnf"),
        ({"ID": "unknown"}, "apt"),
    ],
)
def test_distribution_picks_the_backend_over_added_tools(rig, release, expected):
    for path in ("/usr/bin/dnf", "/usr/bin/zypper", "/usr/bin/pacman", "/sbin/apk"):
        rig.write(path, "")
    os_release(rig, **release)
    assert rig.agent().host.backend().name == expected


def test_no_package_manager(rig):
    os.unlink(rig.paths("/usr/bin/apt-get"))
    with pytest.raises(wa.AgentError, match="no supported package manager"):
        rig.agent().host.backend()


@pytest.mark.parametrize("kind", ["ostree", "transactional", "nixos"])
def test_image_based_systems_are_unsupported(rig, kind):
    host = rig.agent().host
    if kind == "ostree":
        rig.write("/run/ostree-booted", "")
    elif kind == "transactional":
        rig.write("/usr/sbin/transactional-update", "")
        host.statvfs = lambda _: os.statvfs_result((0,) * 8 + (os.ST_RDONLY, 255))
    else:
        os_release(rig, ID="nixos")
    with pytest.raises(wa.AgentError, match="unsupported"):
        host.backend()
    # The heartbeat still works.
    assert host.facts()["reboot_required"] is False


def test_transactional_update_with_writable_root_is_supported(rig):
    rig.write("/usr/sbin/transactional-update", "")
    assert rig.agent().host.backend().name == "apt"


# ---------------------------------------------------------------- zypper


def zypper_rig(rig, rolling=False):
    release = {"ID": "opensuse-tumbleweed" if rolling else "opensuse-leap", "ID_LIKE": "suse"}
    use_tool(rig, "/usr/bin/zypper", **release)
    rig.system.overrides.update(
        {
            "list-updates": ok(ZYPPER_LIST_UPDATES),
            "list-patches": ok(ZYPPER_LIST_PATCHES),
            "--dry-run": ok(ZYPPER_DUP_DRY_RUN),
            "needs-rebooting": ok(),
        }
    )
    return rig.agent().host


def test_zypper_inventory(rig):
    updates = zypper_rig(rig).inventory()["updates"]
    assert [(u["name"], u["current"], u["security"]) for u in updates] == [
        ("curl", "8.6.0-150600.2.2", False),
        ("libz1", "1.2.13-150500.4.3.1", False),
        ("patch:openSUSE-SLE-15.6-2024-2290", None, True),
    ]
    body = json.loads(wa.checkin_body({}, {**zypper_inventory(updates)}))
    assert body["inventory"]["updates"][0]["current"] is None


def zypper_inventory(updates):
    return {"updates": updates, "stale_services": [], "failed_units": [], "reboot_reasons": []}


def test_zypper_dup_plan(rig):
    backend = zypper_rig(rig, rolling=True).backend()
    updates = backend.list_updates()
    assert [u["name"] for u in updates] == ["curl", "libz1"]
    assert all(u["security"] for u in updates)
    assert backend.notes == {"removed_packages": ["libcurl-mini4"]}


@pytest.mark.parametrize(
    "rolling,scope,command",
    [
        (False, "security", "patch --with-interactive --category security"),
        (False, "all", "update"),
        (True, "security", "dup --no-allow-vendor-change"),
        (True, "all", "dup --no-allow-vendor-change"),
    ],
)
def test_zypper_upgrade_command(rig, rolling, scope, command):
    error, _, count = zypper_rig(rig, rolling).backend().upgrade(scope)
    assert error is None and count
    assert " ".join(rig.system.calls[-1]) == "zypper --non-interactive --no-refresh " + command


@pytest.mark.parametrize(
    "codes,error",
    [
        ([102], None),
        ([103, 0], None),
        ([103, 103, 103, 103], "run again"),
        ([107], "exit 107"),
        ([4], "exit 4"),
    ],
)
def test_zypper_exit_codes(rig, codes, error):
    host = zypper_rig(rig)
    remaining = list(codes)
    rig.system.overrides["--no-refresh update"] = lambda: wa.CmdResult(remaining.pop(0))
    outcome = host.backend().upgrade("all")[0]
    assert not remaining
    assert outcome is None if error is None else error in outcome


def test_zypper_failures_are_not_zero_updates(rig):
    host = zypper_rig(rig)
    rig.system.overrides["--non-interactive refresh"] = wa.CmdResult(4, "repository is invalid")
    with pytest.raises(wa.AgentError, match="refresh"):
        host.inventory()
    rig.system.overrides["--non-interactive refresh"] = ok()
    rig.system.overrides["list-updates"] = wa.CmdResult(106, ZYPPER_LIST_UPDATES)
    with pytest.raises(wa.AgentError):
        host.inventory()


@pytest.mark.parametrize("text", ['<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', "<stream>", ""])
def test_zypper_xml_is_not_trusted(text):
    with pytest.raises(wa.AgentError):
        wa.parse_zypper_xml(text)


@pytest.mark.parametrize("code,expected", [(0, False), (102, True), (7, None)])
def test_zypper_needs_rebooting(rig, code, expected):
    host = zypper_rig(rig)
    rig.system.overrides["needs-rebooting"] = wa.CmdResult(code)
    assert host.backend().reboot_hint() is expected
    assert any("zypper" in r for r in host.reboot_reasons()) is bool(expected)


# ---------------------------------------------------------------- pacman


def pacman_rig(rig, qu=PACMAN_QU):
    use_tool(rig, "/usr/bin/pacman", ID="arch")
    rig.write("/proc/stat", "cpu 1\nbtime 5000\n")
    rig.write("/var/lib/pacman/local/ALPM_DB_VERSION", "9\n")
    rig.system.overrides["pacman-conf"] = ok("/var/lib/pacman/\n")
    rig.system.overrides["pacman -Qu"] = ok(qu, 0 if qu else 1)
    rig.system.overrides["pacman -Qq"] = ok("archlinux-keyring\ngnome-keyring\npacman\n")
    backend = rig.agent().host.backend()
    backend.sleep = lambda seconds: None
    return backend


def test_pacman_inventory_never_syncs_the_system_database(rig):
    updates = pacman_rig(rig).list_updates()
    assert [(u["name"], u["current"], u["candidate"], u["security"]) for u in updates] == [
        ("archlinux-keyring", "20260909-1", "20261204-1", True),
        ("audit", "4.2.1-1", "4.2.2-1", True),
    ]
    [sync] = rig.system.ran("-Sy")
    directory = rig.paths("/var/cache/watchtower-agent/pacman")
    assert sync[sync.index("--dbpath") + 1] == directory
    # pacman downloads as an unprivileged user, which has to get into the directory.
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(os.path.dirname(directory)).st_mode) == 0o755
    assert os.readlink(os.path.join(directory, "local")) == "/var/lib/pacman/local"


def test_pacman_no_updates_and_errors(rig):
    backend = pacman_rig(rig, qu="")
    assert backend.list_updates() == []
    assert backend.upgrade("all") == (None, "", 0)
    rig.system.overrides["pacman -Qu"] = wa.CmdResult(1, "", "error: failed to init\n")
    with pytest.raises(wa.AgentError):
        backend.list_updates()
    rig.system.overrides["-Sy --noconfirm"] = wa.CmdResult(1, "error: failed to synchronize")
    with pytest.raises(wa.AgentError, match="pacman -Sy"):
        backend.list_updates()


@pytest.mark.parametrize("scope", ["security", "all"])
def test_pacman_upgrade_is_full_and_keyring_first(rig, scope):
    backend = pacman_rig(rig)
    rig.write("/etc/pacman.conf.pacnew", "")
    error, _, count = backend.upgrade(scope)
    assert error is None and count == 2
    assert rig.system.calls[-2:] == [
        ["pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring"],
        ["pacman", "-Su", "--noconfirm"],
    ]
    assert backend.notes == {"config_files_pending": 1}


def test_pacman_upgrade_failures(rig):
    backend = pacman_rig(rig)
    rig.system.overrides["--needed"] = wa.CmdResult(1, "bad signature")
    assert "exit 1" in backend.upgrade("all")[0]
    assert not rig.system.ran("-Su")
    rig.system.overrides["--needed"] = ok()
    rig.system.overrides["-Su"] = ok("error: command failed to execute correctly\n")
    assert "hook failed" in backend.upgrade("all")[0]


def test_pacman_lock_left_by_a_power_cut_is_removed(rig):
    backend = pacman_rig(rig)
    rig.write("/var/lib/pacman/db.lck", "")
    os.utime(rig.paths("/var/lib/pacman/db.lck"), (4000, 4000))
    assert backend.upgrade("all")[0] is None
    assert not os.path.exists(rig.paths("/var/lib/pacman/db.lck"))


@pytest.mark.parametrize("created,process", [(4000, "pacman"), (6000, "bash")])
def test_pacman_live_lock_is_respected(rig, created, process):
    backend = pacman_rig(rig)
    waits = []
    backend.sleep = waits.append
    rig.write("/var/lib/pacman/db.lck", "")
    rig.write("/proc/77/comm", process + "\n")
    os.utime(rig.paths("/var/lib/pacman/db.lck"), (created, created))
    assert backend.upgrade("all")[0] == "the pacman database is locked"
    assert os.path.exists(rig.paths("/var/lib/pacman/db.lck"))
    assert len(waits) == wa.PacmanBackend.LOCK_POLLS
    assert not rig.system.ran("-Su")


# ---------------------------------------------------------------- apk


def apk_rig(rig):
    use_tool(rig, "/sbin/apk", ID="alpine")
    rig.system.overrides["version -l"] = ok(APK_VERSION)
    return rig.agent().host.backend()


def test_apk_inventory(rig):
    updates = apk_rig(rig).list_updates()
    assert [(u["name"], u["current"], u["candidate"]) for u in updates] == [
        ("apk-tools", "2.14.4-r1", "2.14.15-r0"),
        ("ca-certificates-bundle", "20260413-r0", "20261020-r0"),
        ("musl", "1.2.5-r3", "1.2.5-r4"),
    ]
    assert all(u["security"] for u in updates)


@pytest.mark.parametrize(
    "result",
    [
        wa.CmdResult(2, "2 unavailable, 0 stale"),
        ok("WARNING: updating and opening http://x: DNS lookup error\n"),
    ],
)
def test_apk_update_failure(rig, result):
    backend = apk_rig(rig)
    rig.system.overrides["update"] = result
    with pytest.raises(wa.AgentError):
        backend.list_updates()


def test_apk_upgrade_repairs_first(rig):
    backend = apk_rig(rig)
    rig.write("/etc/ssh/sshd_config.apk-new", "")
    error, _, count = backend.upgrade("security")
    assert error is None and count == 3
    commands = [call[3] for call in rig.system.calls if call[0] == "apk"]
    assert commands == ["update", "fix", "version", "upgrade"]
    assert backend.notes == {"config_files_pending": 1}
    rig.system.calls.clear()
    rig.system.overrides["fix --no-interactive"] = wa.CmdResult(1, "broken")
    assert "apk fix failed" in backend.upgrade("all")[0]
    assert not rig.system.ran("upgrade")


# ---------------------------------------------------------------- kernels without a reboot tool


@pytest.mark.parametrize(
    "running,installed,expected",
    [
        ("6.12.1-arch1-1", ["6.12.1-arch1-1"], None),
        ("6.12.1-arch1-1", ["6.13.0-arch1-1"], "replaced by 6.13.0-arch1-1"),
        ("6.12.1-arch1-1", ["6.12.1-arch1-1", "6.13.0-arch1-1"], "newer kernel"),
        # Another flavour is not an update of the running one.
        ("6.6.63-0-virt", ["6.6.63-0-virt", "6.6.70-0-lts"], None),
        ("6.6.63-0-virt", ["6.6.70-0-virt"], "replaced"),
        # A container or a custom kernel must not ask for reboots.
        ("6.18.33.2-microsoft-standard-WSL2", ["6.13.0-arch1-1"], None),
        ("6.12.1-arch1-1", [], None),
    ],
)
def test_replaced_or_newer_kernel_modules(rig, running, installed, expected):
    use_tool(rig, "/usr/bin/pacman", ID="arch")
    for release in installed:
        rig.write("/lib/modules/%s/kernel/x.ko" % release, "")
    # Left-over directories without modules are not installed kernels.
    rig.write("/lib/modules/9.9.9-arch1-1/updates/dkms.ko", "")
    host = rig.agent().host
    host.uname = lambda: Uname("h", running, "x86_64")
    reasons = host.reboot_reasons()
    assert reasons == [] if expected is None else expected in reasons[0]


# ---------------------------------------------------------------- OpenRC


def stale(rig, pid, comm="x", cgroup="0::/\n", ppid=1):
    rig.write("/proc/%d/maps" % pid, MAPS_STALE)
    rig.write("/proc/%d/cgroup" % pid, cgroup)
    rig.write("/proc/%d/status" % pid, "Name:\t%s\nPPid:\t%d\n" % (comm, ppid))
    rig.write("/proc/%d/comm" % pid, comm + "\n")


def test_openrc_is_detected_only_without_systemd(rig):
    rig.write("/run/openrc/softlevel", "default\n")
    assert isinstance(rig.agent().host.services, wa.Systemd)
    os.rmdir(rig.paths("/run/systemd/system"))
    assert isinstance(rig.agent().host.services, wa.OpenRC)


def test_openrc_failed_services_include_ones_that_never_started(rig):
    make_openrc(rig)
    assert rig.agent().host.failed_units() == ["dies", "nostart"]
    # Nothing crashed: rc-status exits 1 without output.
    rig.system.overrides["rc-status -C --crashed"] = wa.CmdResult(1)
    assert rig.agent().host.failed_units() == ["dies", "nostart"]
    rig.system.overrides["rc-status -C -f ini"] = wa.CmdResult(1)
    with pytest.raises(wa.AgentError):
        rig.agent().host.failed_units()


def test_openrc_maps_processes_to_services(rig):
    make_openrc(rig)
    stale(rig, 10, cgroup="0::/openrc.sshd\n")
    stale(rig, 11)  # start-stop-daemon pidfile
    stale(rig, 12)  # supervise-daemon child
    stale(rig, 13, ppid=11)  # worker of pid 11
    stale(rig, 14, comm="manual")
    stale(rig, 15, cgroup="0::/openrc.watchtower-agent\n")
    rig.write("/run/openrc/daemons/nginx/001", "exec=/usr/sbin/nginx\npidfile=/run/nginx.pid\n")
    rig.write("/run/nginx.pid", "11\n")
    rig.write("/run/openrc/options/chronyd/child_pid", "12\n")
    host = rig.agent().host
    assert host.scan_stale() == (["chronyd", "nginx", "sshd"], False)
    assert host.orphans == ["manual"]
    assert host.reboot_reasons() == ["process without a service uses replaced libraries: manual"]


@pytest.mark.parametrize(
    "unit",
    "networking dbus udev udevd mdev hwdrivers docker containerd libvirtd wpa_supplicant iwd "
    "local watchtower-agent".split(),
)
def test_openrc_protected_services(rig, unit):
    make_openrc(rig)
    assert rig.agent().host.is_protected(unit)
    assert not rig.agent().host.is_protected("sshd")
    assert not rig.system.ran("systemctl")


def test_openrc_patch_restart_and_reboot(rig):
    make_openrc(rig)
    use_tool(rig, "/sbin/apk", ID="alpine")
    rig.system.overrides["version -l"] = ok(APK_VERSION)
    stale(rig, 10, cgroup="0::/openrc.sshd\n")
    stale(rig, 1, comm="init")
    parameters = {"scope": "all", "restart_services": True, "reboot": "if_required"}
    rig.client.tasks = [task(parameters=parameters)]
    rig.run()
    assert ["rc-service", "--ifstarted", "--nodeps", "sshd", "restart"] in rig.system.calls
    assert rig.system.calls[-1] == ["reboot"]
    assert rig.state()["running"]["phase"] == "rebooting"

    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    os.unlink(rig.paths("/proc/1/maps"))
    os.unlink(rig.paths("/proc/10/maps"))
    levels = ["boot", "default"]
    rig.system.overrides["rc-status -r"] = lambda: ok(levels.pop(0) + "\n")
    rig.run()
    [result] = rig.client.results()
    assert result["status"] == "succeeded" and result["result"]["rebooted"]
    assert not levels


def test_openrc_restart_that_leaves_a_service_down(rig):
    make_openrc(rig)
    stale(rig, 10, cgroup="0::/openrc.app\n")
    rig.system.overrides["rc-service app status"] = wa.CmdResult(32, " * status: crashed\n")
    rig.client.tasks = [task("restart_services")]
    rig.run()
    assert rig.client.results()[0]["status"] == "failed"


def test_machine_id_is_generated_on_openrc_only(rig):
    os.unlink(rig.paths("/etc/machine-id"))
    with pytest.raises(wa.AgentError):
        rig.agent().host.machine_id()
    make_openrc(rig)
    first = rig.agent().host.machine_id()
    assert len(first) == 32 and rig.agent().host.machine_id() == first
    rig.agent().enroll("tok")
    assert rig.client.requests[0][1]["machine_id"] == first
    assert Path(rig.paths.credential).read_text() == CREDENTIAL + "\n"


def test_musl_processes_in_bin_are_stale():
    assert wa.has_deleted_code("1-2 r-xp 0 08:01 12 /bin/busybox (deleted)\n")


# ---------------------------------------------------------------- daemon


class Child:
    def __init__(self, on_wait):
        self.on_wait = on_wait
        self.terminated = False

    def wait(self, timeout=None):
        self.on_wait(self, timeout)
        return 0

    def terminate(self):
        self.terminated = True


@pytest.fixture
def restore_signals():
    previous = [signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGINT)]
    yield
    for number, handler in zip((signal.SIGTERM, signal.SIGINT), previous):
        signal.signal(number, handler)


def test_daemon_runs_children_and_waits_for_them_on_stop(restore_signals):
    slept, spawned, finished = [], [], []

    def on_wait(child, timeout):
        if len(spawned) == 3:
            os.kill(os.getpid(), signal.SIGTERM)  # arrives while a run is in progress
        finished.append(child)

    def spawn(command, start_new_session):
        assert command[-1] == "run" and "-I" in command and start_new_session
        spawned.append(Child(on_wait))
        return spawned[-1]

    wa.run_daemon(spawn, slept.append)
    assert len(spawned) == 3 and finished == spawned
    assert not any(child.terminated for child in spawned)
    assert len(slept) >= wa.DAEMON_START_DELAY + 2 * wa.DAEMON_INTERVAL


def test_daemon_survives_failures_and_stops_hung_runs(restore_signals):
    attempts = []

    def on_wait(child, timeout):
        if timeout is not None:
            raise subprocess.TimeoutExpired("run", timeout)
        assert child.terminated
        os.kill(os.getpid(), signal.SIGTERM)

    def spawn(command, start_new_session):
        attempts.append(1)
        if len(attempts) == 1:
            raise OSError("fork failed")
        return Child(on_wait)

    wa.run_daemon(spawn, lambda seconds: None)
    assert len(attempts) == 2


# ---------------------------------------------------------------- dnf after a power cut


@pytest.mark.parametrize("duplicates", [True, False])
def test_dnf_repairs_duplicates_only_after_an_interrupted_upgrade(rig, duplicates):
    use_tool(rig, "/usr/bin/dnf", ID="almalinux", ID_LIKE="rhel")
    rig.system.overrides["check --duplicates"] = wa.CmdResult(1 if duplicates else 0)
    rig.system.overrides["needs-restarting"] = ok()
    rig.client.tasks = [task()]
    rig.run()
    assert not rig.system.ran("--duplicates")

    state = rig.state()
    state["running"] = {
        "id": "cut",
        "task_type": "apply_patches",
        "phase": "executing",
        "boot_id": "boot-0",
        "since": 0,
        "failed_before": [],
        "result": {},
    }
    Path(rig.paths.state).write_text(json.dumps(state))
    rig.client.tasks = []
    rig.run()
    assert rig.state()["interrupted_upgrade"] is True
    rig.client.tasks = [{**task(), "id": "after"}]
    rig.run()
    assert bool(rig.system.ran("remove")) is duplicates
    assert rig.state()["interrupted_upgrade"] is False


# ---------------------------------------------------------------- failed package hooks

HOOK_MESSAGE = "a package hook failed since the last boot; check the boot files, then reboot"

# Captured from apk 2.14 (exit 0) and apk 3.
APK2_TRIGGER_FAILURE = """Executing mkinitfs-3.10.1-r0.trigger
  mkinitfs failed!
  your system may not be bootable
ERROR: mkinitfs-3.10.1-r0.trigger: script exited with error 1
OK: 56 MiB in 28 packages
"""
APK3_TRIGGER_FAILURE = """*   your system may not be bootable
ERROR: lib/apk/exec/mkinitfs-3.15.0-r0.trigger: exited with error 1
1 error; 60.3 MiB in 30 packages
"""
PACMAN_HOOK_FAILURE = "error: command failed to execute correctly\n"


def patch_task(identifier, task_type="apply_patches"):
    parameters = {"scope": "all", "restart_services": False, "reboot": "if_required"}
    item = task(task_type, parameters=parameters if task_type == "apply_patches" else {})
    item["id"] = identifier
    return item


def run_task(rig, identifier, task_type="apply_patches"):
    """One fresh process: state is written to disk and read back."""
    rig.client.tasks = [patch_task(identifier, task_type)]
    rig.run()


def hook_rig(rig, tool):
    """A host with a newer kernel pending a reboot and a hook that fails once."""
    failing = []
    if tool == "pacman":
        pacman_rig(rig)

        def upgrade():
            if failing:
                return ok("")
            failing.append(1)
            rig.system.overrides["pacman -Qu"] = wa.CmdResult(1)
            return ok(PACMAN_HOOK_FAILURE)

        rig.system.overrides["-Su"] = upgrade
    elif tool == "zypper":
        zypper_rig(rig)

        def upgrade():
            failing.append(1)
            rig.system.overrides["list-updates"] = ok("<stream/>")
            rig.system.overrides["list-patches"] = ok("<stream/>")
            return wa.CmdResult(107)

        rig.system.overrides["--no-refresh update"] = upgrade
    else:
        apk_rig(rig)

        def upgrade():
            failing.append(1)
            rig.system.overrides["version -l"] = ok("")
            # Only the trigger keeps failing, through "fix", which still exits 0.
            rig.system.overrides["fix --no-interactive"] = ok(APK2_TRIGGER_FAILURE)
            return wa.CmdResult(1, APK2_TRIGGER_FAILURE)

        rig.system.overrides["upgrade --no-interactive"] = upgrade
    rig.write("/run/reboot-required", "")


def result_of(rig, identifier):
    for path, payload in rig.client.requests:
        if path.endswith("/%s/result" % identifier):
            return payload
    raise AssertionError("no result for " + identifier)


@pytest.mark.parametrize("tool", ["pacman", "zypper", "apk"])
def test_no_automatic_reboot_after_a_failed_hook_until_rebooted(rig, tool):
    hook_rig(rig, tool)
    run_task(rig, "first")
    assert result_of(rig, "first")["status"] == "failed"
    assert rig.state()["hook_failed_boot"] == "boot-1"

    run_task(rig, "second")
    second = result_of(rig, "second")
    assert ["systemctl", "reboot"] not in rig.system.calls
    if tool == "apk":
        # The trigger fails again in "fix", so the task itself fails too.
        assert second["status"] == "failed"
    else:
        assert second["status"] == "succeeded"
        assert second["result"]["reboot_required"] is True
        assert second["result"]["reboot_skipped"] == HOOK_MESSAGE

    # An explicit reboot is the operator's decision.
    run_task(rig, "explicit", "reboot")
    assert ["systemctl", "reboot"] in rig.system.calls


@pytest.mark.parametrize("tool", ["pacman", "zypper"])
def test_automatic_reboot_is_allowed_again_in_a_new_boot(rig, tool):
    hook_rig(rig, tool)
    run_task(rig, "first")
    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    run_task(rig, "later")
    assert ["systemctl", "reboot"] in rig.system.calls


def test_dnf_scriptlet_failure_blocks_the_reboot_even_when_dnf_succeeds(rig):
    use_tool(rig, "/usr/bin/dnf", ID="almalinux", ID_LIKE="rhel")
    rig.system.overrides["needs-restarting"] = ok()
    rig.system.overrides["check-update"] = ok("bash.x86_64 5.2.37-1.fc41 updates\n", 100)
    rig.system.overrides["rpm -qa"] = ok("bash.x86_64 (none) 5.2.26-1.fc41\n")
    rig.system.overrides["rpm -q --qf"] = wa.CmdResult(1)
    rig.system.overrides[" upgrade"] = ok("Error in POSTTRANS scriptlet\nscriptlet failed\n")
    rig.write("/run/reboot-required", "")
    run_task(rig, "first")
    first = result_of(rig, "first")
    assert first["status"] == "succeeded"
    assert first["result"]["reboot_skipped"] == HOOK_MESSAGE
    assert ["systemctl", "reboot"] not in rig.system.calls


def test_hook_marker_is_kept_when_a_later_step_raises(rig):
    apk_rig(rig)
    rig.system.overrides["fix --no-interactive"] = ok(APK3_TRIGGER_FAILURE)
    rig.system.overrides["version -l"] = wa.CmdResult(1, "broken")
    run_task(rig, "first")
    assert rig.state()["hook_failed_boot"] == "boot-1"


@pytest.mark.parametrize("output", [APK2_TRIGGER_FAILURE, APK3_TRIGGER_FAILURE])
def test_apk_trigger_failure_is_a_failed_upgrade_even_with_exit_zero(rig, output):
    backend = apk_rig(rig)
    rig.system.overrides["version -l"] = ok("")
    rig.system.overrides["fix --no-interactive"] = ok(output)
    assert "hook failed" in backend.upgrade("all")[0]


def test_state_without_the_hook_marker_still_loads():
    old = wa.fresh_state()
    old.pop("hook_failed_boot", None)
    old["finished"] = ["kept"]
    state = wa.parse_state(json.dumps(old))
    assert state["hook_failed_boot"] is None and state["finished"] == ["kept"]
    with pytest.raises(ValueError):
        wa.parse_state(json.dumps({**old, "hook_failed_boot": 5}))


# ---------------------------------------------------------------- failed session units

SESSION_FAILURES = ["session-3.scope", "user-runtime-dir@0.service", "user@1000.service"]


def failed_listing(units):
    return ok("".join("%s loaded failed failed x\n" % unit for unit in units))


@pytest.mark.parametrize("other", [[], ["nginx.service"]])
def test_session_units_do_not_fail_an_upgrade(rig, other):
    # They fail while the upgrade runs.
    rig.system.overrides["list-units"] = lambda: failed_listing(
        SESSION_FAILURES + other
        if any("-s" not in call for call in rig.system.ran("--with-new-pkgs"))
        else []
    )
    run_task(rig, "first")
    first = result_of(rig, "first")
    assert first["result"]["new_failed_units"] == other
    assert first["status"] == ("failed" if other else "succeeded")
    # The operator still sees them.
    assert rig.agent().host.inventory()["failed_units"] == sorted(SESSION_FAILURES + other)


def test_session_units_do_not_fail_the_post_boot_check(rig):
    rig.write("/run/reboot-required", "")
    run_task(rig, "first")
    assert ["systemctl", "reboot"] in rig.system.calls
    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    os.unlink(rig.paths("/run/reboot-required"))
    rig.system.overrides["list-units"] = failed_listing(SESSION_FAILURES)
    rig.client.tasks = []
    rig.run()
    first = result_of(rig, "first")
    assert first["status"] == "succeeded" and first["result"]["new_failed_units"] == []


# ---------------------------------------------------------------- OpenRC and containers


def test_openrc_container_processes_are_not_host_reboot_reasons(rig):
    make_openrc(rig)
    os.makedirs(rig.paths("/proc/1/ns"), exist_ok=True)
    os.symlink("mnt:[1]", rig.paths("/proc/1/ns/mnt"))
    for pid, comm, namespace in ((20, "in-container", "mnt:[2]"), (21, "on-host", "mnt:[1]")):
        stale(rig, pid, comm=comm)
        os.makedirs(rig.paths("/proc/%d/ns" % pid))
        os.symlink(namespace, rig.paths("/proc/%d/ns/mnt" % pid))
    stale(rig, 22, comm="unreadable")
    host = rig.agent().host
    host.scan_stale()
    assert host.orphans == ["on-host", "unreadable"]
