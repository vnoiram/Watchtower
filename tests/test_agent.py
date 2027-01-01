from __future__ import annotations

import ast
import io
import json
import os
import signal
import ssl
import stat
import subprocess
import sys
import threading
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent import watchtower_agent as wa

Uname = namedtuple("Uname", "nodename release machine")
CREDENTIAL = "wta_secret-credential"

APT_SIMULATION = """\
NOTE: This is only a simulation!
Reading package lists...
Calculating upgrade...
The following NEW packages will be installed:
Inst libc6 [2.36-9+deb12u7] (2.36-9+deb12u9 Debian:12.9/stable, Debian-Security:12/stable-security \
[amd64])
Inst linux-image-6.1.0-28-amd64 (6.1.119-1 Debian-Security:12/stable-security [amd64])
Inst linux-image-amd64 [6.1.115-1] (6.1.119-1 Debian-Security:12/stable-security [amd64])
Inst foo:i386 [1:2.0-1] (1:2.1-1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [i386]) []
Inst bar [1.0] (1.1 Ubuntu:24.04/noble-updates [all]) [baz:amd64 ]
Inst esm [1.0] (1.0+esm1 UbuntuESMApps:24.04/noble-apps-security [amd64])
Conf libc6 (2.36-9+deb12u9 Debian:12.9/stable [amd64])
"""

APT_POLICY = """\
bar:
  Installed: 1.0
  Candidate: 1.1
  Version table:
     2.0~bpo 100
        100 http://deb.example.com/debian bookworm-security/main amd64 Packages
     1.1 500
        500 http://archive.example.com/ubuntu noble-updates/main amd64 Packages
     1.0.5 500
        500 http://security.example.com/ubuntu noble-security/main amd64 Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
qux:
  Installed: 1.0
  Candidate: 1.1
  Version table:
     1.1 500
        500 http://archive.example.com/ubuntu noble-updates/main amd64 Packages
 *** 1.0 500
        500 http://security.example.com/ubuntu noble-security/main amd64 Packages
        100 /var/lib/dpkg/status
"""

DNF4_CHECK_UPDATE = """\

bash.x86_64                       5.2.26-4.fc41                  updates
a-very-long-package-name-that-wraps-the-line.noarch
                                  1:2.0-1.fc41                   updates
kernel-core.x86_64                6.11.5-300.fc41                updates
Obsoleting Packages
grub2-tools.x86_64                2.12-1.fc41                    updates
    grub2-tools.x86_64            2.06-1.fc41                    @System
"""

DNF5_CHECK_UPDATE = """\
bash.x86_64     5.2.37-1.fc41   updates
vim-data.noarch 2:9.1.900-1.fc41 updates

Obsoleting packages
new.x86_64 1.0-1.fc41 updates
"""

MAPS_STALE = (
    "7f0000000000-7f0000001000 r-xp 00000000 08:01 12 /usr/lib/x86_64/libssl.so.3 (deleted)\n"
)
MAPS_CLEAN = (
    "7f0000000000-7f0000001000 r-xp 00000000 08:01 12 /usr/lib/x86_64/libssl.so.3\n"
    "7f0000002000-7f0000003000 rw-p 00000000 08:01 13 /usr/lib/data (deleted)\n"
    "7f0000004000-7f0000005000 r-xp 00000000 00:01 14 /memfd:jit (deleted)\n"
)


def ok(stdout="", code=0):
    return wa.CmdResult(code, stdout)


class FakeSystem:
    """Command runner standing in for apt, dpkg and systemctl."""

    def __init__(self):
        self.calls = []
        self.failed = []
        self.simulation = APT_SIMULATION
        self.policy = ""
        self.overrides = {}
        self.active = {}
        self.fail_after_upgrade = []
        self.system_state = ["running"]

    def __call__(self, argv, timeout, env=None):
        self.calls.append(list(argv))
        joined = " ".join(argv)
        for needle, result in self.overrides.items():
            if needle in joined:
                return result() if callable(result) else result
        if argv[0] == "apt-get":
            if "-s" in argv:
                return ok(self.simulation)
            if "install" in argv or "upgrade" in argv:
                self.failed += self.fail_after_upgrade
                return ok("done http://user:hunter2@repo.example.com/x\n")
            return ok()
        if argv[:2] == ["apt-mark", "showauto"]:
            return ok("libc6\nfoo:i386\nunrelated\n")
        if argv[0] == "apt-cache":
            return ok(self.policy)
        if argv[:2] == ["systemctl", "list-units"]:
            return ok("".join("%s loaded failed failed x\n" % unit for unit in self.failed))
        if argv[:2] == ["systemctl", "is-active"]:
            return ok(self.active.get(argv[-1], "active") + "\n")
        if argv[:2] == ["systemctl", "is-system-running"]:
            state = self.system_state.pop(0) if len(self.system_state) > 1 else self.system_state[0]
            return ok(state + "\n")
        return ok()

    def ran(self, needle):
        return [call for call in self.calls if needle in " ".join(call)]


class FakeClient:
    def __init__(self):
        self.requests = []
        self.tasks = []
        self.statuses = []
        self.inventory_requested = False
        self.on_post = None

    def post(self, path, body, credential=None):
        self.requests.append((path, json.loads(body)))
        if self.on_post:
            self.on_post(path)
        status = self.statuses.pop(0) if self.statuses else None
        if isinstance(status, Exception):
            raise status
        if path.endswith("/enroll"):
            return status or 201, {"host_id": 7, "credential": CREDENTIAL}
        if path.endswith("/checkin"):
            task = self.tasks.pop(0) if self.tasks else None
            data = {"task": task, "inventory_requested": self.inventory_requested}
            return status or 200, data
        return status or 200, {}

    def results(self):
        return [body for path, body in self.requests if path.endswith("/result")]

    def checkins(self):
        return [body for path, body in self.requests if path.endswith("/checkin")]


class Rig:
    def __init__(self, root):
        self.root = Path(root)
        self.paths = wa.Paths(str(root))
        self.system = FakeSystem()
        self.client = FakeClient()
        self.now = 1000.0
        self.wall = 1_000_000.0
        self.write("/usr/bin/apt-get", "")
        self.write("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
        self.write("/etc/os-release", 'ID=debian\nPRETTY_NAME="Debian 12"\nVERSION_ID="12"\n')
        self.write("/proc/sys/kernel/random/boot_id", "boot-1\n")
        os.makedirs(self.paths("/run/systemd/system"))
        wa.ensure_dir(self.paths.state_dir)
        wa.atomic_write(self.paths.credential, CREDENTIAL + "\n")
        self.config = {
            "server_url": "https://tower.example.com",
            "ca_file": None,
            "allow_actions": ["apply_patches", "restart_services", "reboot"],
            "never_restart": [],
            "inventory_interval_seconds": 21600,
        }

    def write(self, path, text):
        target = Path(self.paths(path))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def process(self, pid, unit, maps=MAPS_STALE, slice_="system.slice"):
        self.write("/proc/%d/maps" % pid, maps)
        self.write("/proc/%d/cgroup" % pid, "0::/%s/%s\n" % (slice_, unit))

    def agent(self):
        host = wa.Host(
            self.paths,
            self.system,
            self.config["never_restart"],
            uname=lambda: Uname("web1", "6.1.0-27-amd64", "x86_64"),
        )

        def sleep(seconds):
            self.now += seconds

        return wa.Agent(
            self.paths,
            self.config,
            self.client,
            host,
            monotonic=lambda: self.now,
            wall=lambda: self.wall,
            sleep=sleep,
        )

    def run(self):
        agent = self.agent()
        agent.run()
        return agent

    def state(self):
        return json.loads(Path(self.paths.state).read_text())


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def task(task_type="apply_patches", parameters=None, task_id=1, within=3600):
    if parameters is None and task_type == "apply_patches":
        parameters = {"scope": "security", "restart_services": True, "reboot": "never"}
    return {
        "id": task_id,
        "task_type": task_type,
        "parameters": parameters or {},
        "reboot_within_seconds": within,
    }


def reboot_task(**kwargs):
    parameters = {"scope": "all", "restart_services": False, "reboot": "if_required"}
    return task(parameters=parameters, **kwargs)


# ---------------------------------------------------------------- parsers


def test_apt_simulation_parser():
    updates = {item["name"]: item for item in wa.parse_apt_simulation(APT_SIMULATION)}
    # Newly pulled-in kernel image is not an update; its metapackage is.
    assert sorted(updates) == ["bar", "esm", "foo:i386", "libc6", "linux-image-amd64"]
    assert updates["libc6"]["security"] and updates["libc6"]["current"] == "2.36-9+deb12u7"
    assert updates["linux-image-amd64"]["security"]
    assert updates["foo:i386"]["security"] and updates["foo:i386"]["candidate"] == "1:2.1-1"
    assert updates["esm"]["security"]
    assert not updates["bar"]["security"]


def test_apt_policy_finds_security_fix_hidden_by_a_newer_update():
    assert wa.parse_apt_policy(APT_POLICY) == {"bar": "1.0.5"}


@pytest.mark.parametrize("text", [DNF4_CHECK_UPDATE, DNF5_CHECK_UPDATE])
def test_dnf_check_update_parser(text):
    found = wa.parse_check_update(text)
    assert "new.x86_64" not in found and "grub2-tools.x86_64" not in found
    assert "bash.x86_64" in found
    if text is DNF4_CHECK_UPDATE:
        assert found["a-very-long-package-name-that-wraps-the-line.noarch"] == "1:2.0-1.fc41"
        assert found["kernel-core.x86_64"] == "6.11.5-300.fc41"
        assert len(found) == 3
    else:
        assert found["vim-data.noarch"] == "2:9.1.900-1.fc41"
        assert len(found) == 2


def test_dnf_check_update_ignores_chatter():
    text = "Last metadata expiration check: 0:00:01 ago.\nSecurity: kernel is an installed update\n"
    assert wa.parse_check_update(text) == {}


def test_kernel_comparison():
    installed = ["6.1.0-27-amd64", "6.1.0-28-amd64", "6.1.0-99-rt-amd64"]
    assert wa.newer_kernel("6.1.0-27-amd64", installed) == "6.1.0-28-amd64"
    assert wa.newer_kernel("6.1.0-28-amd64", installed) is None
    # Container or custom kernel: never ask for a reboot.
    assert wa.newer_kernel("6.18.0-custom", installed) is None
    fedora = ["6.9.1-200.fc40.x86_64", "6.11.4-301.fc41.x86_64"]
    assert wa.newer_kernel(fedora[0], fedora) == fedora[1]


def test_cgroup_and_maps():
    assert wa.unit_from_cgroup("0::/system.slice/nginx.service\n") == "nginx.service"
    assert wa.unit_from_cgroup("1:name=systemd:/system.slice/a.service/sub\n") == "a.service"
    assert wa.unit_from_cgroup("0::/user.slice/user-0.slice/user@0.service/x.service\n") is None
    assert wa.unit_from_cgroup("0::/machine.slice/systemd-nspawn@a.service\n") is None
    assert wa.unit_from_cgroup("0::/system.slice/docker-abc.scope\n") is None
    assert wa.has_deleted_code(MAPS_STALE)
    assert not wa.has_deleted_code(MAPS_CLEAN)


def test_protected_units(rig):
    host = wa.Host(rig.paths, rig.system, ["postgres*", "app.service"])
    for unit in (
        "dbus-broker.service",
        "systemd-journald.service",
        "user@1000.service",
        "getty@tty1.service",
        "docker.service",
        "podman-restart.service",
        "watchtower-agent.service",
        "postgresql.service",
        "app.service",
    ):
        assert host.is_protected(unit), unit
    assert not host.is_protected("nginx.service")
    assert not host.is_protected("docker-proxy-thing.service")


def test_stale_scan_and_reboot_reasons(rig):
    rig.process(1, "init.scope", slice_="")
    rig.process(10, "nginx.service")
    rig.process(11, "dbus.service")
    rig.process(12, "watchtower-agent.service")
    rig.process(13, "ssh.service", maps=MAPS_CLEAN)
    rig.write("/run/reboot-required", "")
    rig.write("/boot/vmlinuz-6.1.0-27-amd64", "")
    rig.write("/boot/vmlinuz-6.1.0-28-amd64", "")
    host = rig.agent().host
    inventory = host.inventory()
    assert inventory["stale_services"] == ["nginx.service"]
    reasons = " | ".join(inventory["reboot_reasons"])
    for expected in ("reboot-required", "6.1.0-28-amd64", "PID 1", "dbus.service"):
        assert expected in reasons
    assert "watchtower-agent" not in reasons


def test_inventory_without_systemd(rig):
    os.rmdir(rig.paths("/run/systemd/system"))
    rig.process(10, "nginx.service")
    rig.system.failed = ["x.service"]
    inventory = rig.agent().host.inventory()
    assert inventory["stale_services"] == [] and inventory["failed_units"] == []
    assert inventory["updates"]
    assert not rig.system.ran("systemctl")


def test_apt_refresh_failure_is_not_zero_updates(rig):
    rig.system.overrides["update"] = ok("W: Failed to fetch http://x  Could not resolve\n")
    with pytest.raises(wa.AgentError):
        rig.agent().host.inventory()
    rig.run()
    body = rig.client.checkins()[0]
    assert "inventory" not in body and body["facts"]["hostname"] == "web1"
    assert rig.state()["inventory_at"] is None
    # Backed off on the next tick, retried later.
    rig.wall += 300
    rig.run()
    assert len(rig.system.ran("update")) == 2  # direct call above plus the first run
    rig.wall += wa.INVENTORY_RETRY_SECONDS
    rig.run()
    assert len(rig.system.ran("update")) == 3


def dnf_system(rig, check_code=100, needs=None):
    os.unlink(rig.paths("/usr/bin/apt-get"))
    rig.write("/usr/bin/dnf", "")
    rig.system.overrides.update(
        {
            "--security check-update": ok("unused"),
            "check-update --security": ok("bash.x86_64 5.2.37-1.fc41 updates\n", 100),
            "check-update --refresh": ok(DNF5_CHECK_UPDATE, check_code),
            "rpm -qa": ok(
                "bash.x86_64 (none) 5.2.26-1.fc41\nvim-data.noarch 2 9.1.800-1.fc41\n"
                "other.x86_64 (none) 1-1\n"
            ),
            "needs-restarting": needs or wa.CmdResult(1, "No such command: needs-restarting\n"),
            "rpm -q --qf": wa.CmdResult(1, "package is not installed\n"),
        }
    )
    return rig.agent().host


def test_dnf_inventory(rig):
    host = dnf_system(rig)
    updates = host.inventory()["updates"]
    assert updates == [
        {
            "name": "bash.x86_64",
            "current": "5.2.26-1.fc41",
            "candidate": "5.2.37-1.fc41",
            "security": True,
        },
        {
            "name": "vim-data.noarch",
            "current": "2:9.1.800-1.fc41",
            "candidate": "2:9.1.900-1.fc41",
            "security": False,
        },
    ]
    assert all("--setopt=*.skip_if_unavailable=False" in c for c in rig.system.ran("check-update"))


def test_dnf_refresh_failure(rig):
    host = dnf_system(rig, check_code=1)
    with pytest.raises(wa.AgentError):
        host.inventory()


@pytest.mark.parametrize("scope", ["security", "all"])
def test_dnf_upgrade(rig, scope):
    host = dnf_system(rig)
    rig.system.overrides["-y --setopt"] = ok("Complete!\n")
    error, output, count = host.backend().upgrade(scope)
    assert error is None and "Complete" in output
    assert count == (1 if scope == "security" else 2)
    command = rig.system.ran("upgrade")[-1]
    assert ("--security" in command) == (scope == "security")
    assert "--setopt=obsoletes=False" in command


def test_dnf_needs_restarting_verdicts(rig):
    required = wa.CmdResult(1, "Reboot is required to fully utilize these updates.\n")
    assert dnf_system(rig, needs=required).backend().reboot_hint() is True
    rig.system.overrides["needs-restarting"] = ok("Reboot should not be necessary.\n")
    assert wa.DnfBackend(rig.system).reboot_hint() is False
    rig.system.overrides["needs-restarting"] = wa.CmdResult(1, "No such command\n")
    assert wa.DnfBackend(rig.system).reboot_hint() is None


def test_dnf_kernel_fallback(rig):
    host = dnf_system(rig)
    rig.system.overrides["rpm -q --qf"] = ok("6.1.0-27-amd64\n6.1.0-30-amd64\n")
    assert any("6.1.0-30" in reason for reason in host.reboot_reasons())


def test_apt_upgrade_commands(rig):
    rig.system.policy = APT_POLICY
    error, _, count = rig.agent().host.backend().upgrade("security")
    assert error is None and count == 5
    install = rig.system.ran("install")[0]
    assert "--no-remove" in install and "--only-upgrade" in install
    assert "foo:i386=1:2.1-1" in install and "bar=1.0.5" in install
    assert not any("linux-image-6.1.0-28" in arg for arg in install)
    assert rig.system.calls[0][0] == "dpkg"
    # Only the auto flags that the install would have cleared are restored.
    assert ["apt-mark", "auto", "foo:i386", "libc6"] in rig.system.calls

    rig.system.calls.clear()
    rig.agent().host.backend().upgrade("all")
    upgrade = rig.system.ran("--with-new-pkgs")[-1]
    assert "--no-remove" in upgrade and "-s" not in upgrade
    assert not rig.system.ran("dist-upgrade")


def test_apt_refresh_waits_for_the_index_lock(rig):
    busy = wa.CmdResult(100, "E: Could not get lock /var/lib/apt/lists/lock")
    replies = [busy, busy, ok()]
    rig.system.overrides["update"] = lambda: replies.pop(0)
    waits = []
    wa.AptBackend(rig.system, sleep=waits.append).refresh()
    assert waits == [wa.LOCK_WAIT] * 2
    rig.system.overrides["update"] = busy
    waits.clear()
    with pytest.raises(wa.AgentError):
        wa.AptBackend(rig.system, sleep=waits.append).refresh()
    assert len(waits) == wa.LOCK_ATTEMPTS - 1


def test_apt_upgrade_failures(rig):
    rig.system.overrides = {"--only-upgrade": wa.CmdResult(100, "would remove")}
    assert "exit 100" in rig.agent().host.backend().upgrade("security")[0]
    rig.system.simulation = ""
    rig.system.overrides = {}
    assert rig.agent().host.backend().upgrade("security") == (None, "", 0)


# ---------------------------------------------------------------- state machine


def test_successful_patch_task(rig):
    rig.process(10, "nginx.service")
    rig.process(11, "docker.service")
    rig.client.tasks = [task()]
    rig.run()
    [result] = rig.client.results()
    assert result["status"] == "succeeded" and "error" not in result
    assert result["result"]["restarted_units"] == ["nginx.service"]
    assert ["systemctl", "try-restart", "--", "nginx.service"] in rig.system.calls
    assert not rig.system.ran("try-restart -- docker")
    assert "hunter2" not in json.dumps(result) and "***@repo.example.com" in json.dumps(result)
    assert not rig.system.ran("systemctl reboot")
    assert len(rig.client.checkins()) == 2 and "inventory" in rig.client.checkins()[1]
    state = rig.state()
    assert state["running"] is None and state["pending"] is None and state["finished"] == [1]


def test_task_is_persisted_before_execution(rig):
    seen = []

    def check():
        seen.append(rig.state()["running"]["phase"])
        return ok()

    rig.system.overrides["--configure"] = check
    rig.client.tasks = [task()]
    rig.run()
    assert seen == ["executing"]


@pytest.mark.parametrize(
    "bad",
    [
        task("run_shell", {"cmd": "id"}),
        task(parameters={"scope": "everything"}),
        task(parameters={"scope": "all", "packages": ["evil"]}),
        task(parameters={"restart_services": "yes"}),
        task(parameters={"reboot": "always"}),
        task("restart_services", {"units": ["sshd.service"]}),
        task("reboot", {"force": True}),
        {"id": 1, "task_type": "reboot", "parameters": ["x"]},
        {"id": 1, "task_type": None},
    ],
)
def test_untrusted_tasks_execute_nothing(rig, bad):
    agent = rig.agent()
    agent.state = wa.fresh_state()
    agent.handle(bad, CREDENTIAL)
    assert rig.client.results()[0]["status"] == "failed"
    assert not rig.system.ran("install") and not rig.system.ran("dpkg")
    assert not rig.system.ran("reboot") and not rig.system.ran("try-restart")


@pytest.mark.parametrize("task_id", [None, True, "../../x", "a" * 65, -1, {"a": 1}])
def test_invalid_task_id_is_ignored(rig, task_id):
    rig.client.tasks = [task(task_id=task_id)]
    rig.run()
    assert not rig.client.results() and not rig.system.ran("dpkg")


def test_local_config_denies_actions(rig):
    rig.config["allow_actions"] = []
    for number, kind in enumerate(("apply_patches", "restart_services", "reboot"), 1):
        rig.client.tasks = [task(kind, task_id=number)]
        rig.run()
        assert rig.client.results()[-1]["status"] == "failed"
        assert "not allowed" in rig.client.results()[-1]["error"]
    assert rig.client.results()[-1]["result"]["reboot_skipped"]
    assert not rig.system.ran("dpkg") and not rig.system.ran("systemctl reboot")


def test_restart_denied_but_patching_allowed(rig):
    rig.config["allow_actions"] = ["apply_patches"]
    rig.process(10, "nginx.service")
    rig.client.tasks = [task()]
    rig.run()
    result = rig.client.results()[0]
    assert result["status"] == "succeeded" and result["result"]["restart_skipped"]
    assert not rig.system.ran("try-restart")


def test_upgrade_failure_never_restarts_or_reboots(rig):
    rig.process(10, "nginx.service")
    rig.write("/run/reboot-required", "")
    rig.system.overrides["-y --no-remove"] = wa.CmdResult(100, "boom")
    rig.client.tasks = [reboot_task()]
    rig.run()
    assert rig.client.results()[0]["status"] == "failed"
    assert not rig.system.ran("try-restart") and not rig.system.ran("systemctl reboot")


def test_new_failed_unit_blocks_reboot(rig):
    rig.write("/run/reboot-required", "")
    rig.system.failed = ["old.service"]
    rig.system.fail_after_upgrade = ["new.service"]
    rig.client.tasks = [reboot_task()]
    rig.run()
    result = rig.client.results()[0]
    assert result["status"] == "failed"
    assert result["result"]["new_failed_units"] == ["new.service"]
    assert not rig.system.ran("systemctl reboot")


@pytest.mark.parametrize("state,broken", [("active", False), ("failed", True)])
def test_restart_refusal_versus_breakage(rig, state, broken):
    rig.process(10, "auditd.service")
    rig.system.overrides["try-restart"] = wa.CmdResult(1, "refused")
    rig.system.active["auditd.service"] = state
    rig.client.tasks = [task("restart_services")]
    rig.run()
    result = rig.client.results()[0]
    assert result["status"] == ("failed" if broken else "succeeded")
    assert result["result"]["restart_failed_units"] == ["auditd.service"]


def test_crash_loop_after_restart_is_a_failure(rig):
    rig.process(10, "app.service")
    rig.system.active["app.service"] = "activating"
    rig.client.tasks = [task("restart_services")]
    rig.run()
    assert rig.client.results()[0]["status"] == "failed"


@pytest.mark.parametrize(
    "allowed,parameters,within,reason",
    [
        (["apply_patches"], "if_required", 3600, "local config"),
        (["apply_patches", "reboot"], "if_required", 0, "window"),
        (["apply_patches", "reboot"], "if_required", None, "window"),
        (["apply_patches", "reboot"], "never", 3600, "does not permit"),
    ],
)
def test_reboot_skipped(rig, allowed, parameters, within, reason):
    rig.config["allow_actions"] = allowed
    rig.write("/run/reboot-required", "")
    rig.client.tasks = [
        task(parameters={"scope": "all", "reboot": parameters}, within=within),
    ]
    rig.run()
    result = rig.client.results()[0]
    assert result["status"] == "succeeded"
    assert reason in result["result"]["reboot_skipped"]
    assert not rig.system.ran("systemctl reboot")


def test_deadline_is_measured_from_receipt(rig):
    rig.write("/run/reboot-required", "")

    def slow():
        rig.now += 100
        return ok()

    rig.system.overrides["--configure"] = slow
    rig.client.tasks = [reboot_task(within=99)]
    rig.run()
    assert "window" in rig.client.results()[0]["result"]["reboot_skipped"]


def test_no_reboot_when_not_required(rig):
    rig.client.tasks = [reboot_task()]
    rig.run()
    assert rig.client.results()[0]["status"] == "succeeded"
    assert not rig.system.ran("systemctl reboot")


@pytest.mark.parametrize("make", [reboot_task, lambda: task("reboot")])
def test_reboot_and_post_boot_verification(rig, make):
    if make is reboot_task:
        rig.write("/run/reboot-required", "")
    rig.client.tasks = [make()]
    rig.run()
    assert rig.system.calls[-1] == ["systemctl", "reboot"]
    assert rig.state()["running"]["phase"] == "rebooting"
    assert not rig.client.results()

    # Same boot, still within the grace period: do nothing at all.
    requests = len(rig.client.requests)
    rig.now += 60
    rig.run()
    assert len(rig.client.requests) == requests

    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    if make is reboot_task:
        os.unlink(rig.paths("/run/reboot-required"))
    rig.now = 30.0
    rig.system.system_state = ["starting", "starting", "running"]
    rig.run()
    [result] = rig.client.results()
    assert result["status"] == "succeeded" and result["result"]["rebooted"]
    assert len(rig.system.ran("is-system-running")) == 3


def test_post_boot_new_failed_unit_and_settle_limit(rig):
    rig.client.tasks = [task("reboot")]
    rig.run()
    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    rig.system.system_state = ["starting"]
    rig.system.failed = ["db.service", wa.OWN_UNIT]
    rig.run()
    result = rig.client.results()[0]
    assert result["status"] == "failed"
    assert result["result"]["new_failed_units"] == ["db.service"]
    assert rig.now <= 1000 + wa.BOOT_SETTLE + 5


def test_post_boot_verification_error(rig):
    rig.client.tasks = [task("reboot")]
    rig.run()
    rig.write("/proc/sys/kernel/random/boot_id", "boot-2\n")
    rig.system.overrides["list-units"] = wa.CmdResult(1, "no bus")
    rig.run()
    assert "verification failed" in rig.client.results()[0]["error"]


def test_reboot_that_never_happens(rig):
    rig.client.tasks = [task("reboot")]
    rig.run()
    rig.now += wa.REBOOT_WAIT + 1
    rig.run()
    assert rig.client.results()[0]["error"] == "reboot did not happen"


def test_reboot_command_failure(rig):
    rig.system.overrides["systemctl reboot"] = wa.CmdResult(1, "inhibited")
    rig.client.tasks = [task("reboot")]
    rig.run()
    assert "reboot command failed" in rig.client.results()[0]["error"]
    assert rig.state()["running"] is None


def test_interrupted_execution_is_not_repeated(rig):
    def die():
        raise KeyboardInterrupt

    rig.system.overrides["--configure"] = die
    rig.client.tasks = [task()]
    with pytest.raises(KeyboardInterrupt):
        rig.run()
    rig.system.overrides = {}
    rig.system.calls.clear()
    rig.client.tasks = [task()]  # the tower resends the dispatched task
    rig.run()
    assert rig.client.results()[0]["error"] == "interrupted"
    assert not rig.system.ran("dpkg")


def test_unexpected_exception_becomes_a_failed_result(rig):
    def explode():
        raise RuntimeError("surprise")

    rig.system.overrides["--configure"] = explode
    rig.client.tasks = [task()]
    rig.run()
    assert "surprise" in rig.client.results()[0]["error"]


@pytest.mark.parametrize("failure", [wa.TransportError("down"), 500, 401, 429])
def test_unsent_result_is_kept_and_blocks_new_tasks(rig, failure):
    rig.client.tasks = [task()]
    rig.client.statuses = [200, failure]
    rig.run()
    assert rig.state()["pending"]["status"] == "succeeded"
    rig.client.statuses = [failure]
    rig.client.tasks = [task(task_id=2)]
    rig.system.calls.clear()
    rig.run()
    assert rig.state()["pending"]["id"] == 1 and not rig.system.ran("dpkg")
    assert len(rig.client.checkins()) == 1
    rig.client.tasks = []
    rig.run()
    assert rig.state()["pending"] is None
    assert rig.client.results()[-1]["status"] == "succeeded"


@pytest.mark.parametrize("statuses", [[404], [409], [422, 422], [413, 400]])
def test_rejected_result_is_dropped(rig, statuses):
    rig.client.tasks = [task()]
    rig.client.statuses = [200] + statuses
    rig.run()
    assert rig.state()["pending"] is None


def test_oversized_result_falls_back_to_minimal(rig):
    rig.client.tasks = [task()]
    rig.client.statuses = [200, 413]
    rig.run()
    assert rig.client.results()[1] == {"status": "succeeded", "result": {"truncated": True}}
    assert rig.state()["pending"] is None


def test_same_task_id_never_runs_twice(rig):
    rig.client.tasks = [task()]
    rig.run()
    rig.system.calls.clear()
    rig.client.tasks = [task()]
    rig.run()
    assert not rig.system.ran("dpkg")
    assert rig.client.results()[-1]["error"] == "task was already handled"


@pytest.mark.parametrize(
    "garbage",
    [
        b"{",
        b"[]",
        b"\xff\xfe",
        b"[" * 100000,
        b'{"running": {"id": 1}}',
        b'{"pending": {"id": "../x", "status": "succeeded", "result": {}}}',
        b'{"finished": 5}',
        b'{"inventory_at": "x"}',
    ],
)
def test_corrupt_state_is_moved_aside_and_nothing_reruns(rig, garbage):
    Path(rig.paths.state).write_bytes(garbage)
    rig.client.tasks = [task()]
    rig.run()
    assert os.path.exists(rig.paths.state + ".corrupt")
    assert not rig.system.ran("dpkg")
    assert "state was lost" in rig.client.results()[0]["error"]
    rig.client.tasks = [task(task_id=2)]
    rig.run()
    assert rig.client.results()[-1]["status"] == "succeeded"


def test_lost_marker_survives_a_failed_checkin(rig):
    Path(rig.paths.state).write_text("nonsense")
    rig.client.statuses = [wa.TransportError("down")]
    rig.run()
    assert rig.state()["lost"] is True
    rig.run()
    assert rig.state()["lost"] is False


def test_refresh_inventory_collects_once(rig):
    agent = rig.agent()
    agent.state = wa.fresh_state()
    agent.handle(task("refresh_inventory"), CREDENTIAL)
    assert rig.client.results()[0]["result"] == {"pending_updates": 5}
    assert "inventory" in rig.client.checkins()[0]
    assert len(rig.system.ran("update")) == 1


def test_inventory_schedule(rig):
    def sent():
        rig.run()
        return "inventory" in rig.client.checkins()[-1]

    assert sent()
    rig.wall += 300
    assert not sent()
    rig.client.inventory_requested = True
    assert not sent()  # noted now, collected on the next tick
    rig.client.inventory_requested = False
    assert sent()
    rig.wall += 21600
    assert sent()
    rig.wall -= 100000  # clock stepped backwards
    assert sent()


def test_rejected_inventory_still_sends_heartbeat(rig):
    rig.client.statuses = [422]
    rig.run()
    first, second = rig.client.checkins()
    assert "inventory" in first and "inventory" not in second


def test_unexpected_inventory_error_keeps_heartbeat(rig):
    def explode():
        raise ValueError("bad")

    rig.system.overrides["-s upgrade"] = explode
    rig.run()
    assert "inventory" not in rig.client.checkins()[0]


def test_not_enrolled(rig):
    os.unlink(rig.paths.credential)
    with pytest.raises(wa.AgentError):
        rig.run()


def test_enroll(rig):
    rig.write("/var/lib/watchtower-agent/state.json", '{"finished": [1]}')
    rig.agent().enroll("tok")
    body = rig.client.requests[0][1]
    assert set(body) == {"token", "machine_id", "hostname", "facts"}
    assert set(body["facts"]) == {
        "os_id",
        "os_name",
        "os_version",
        "kernel",
        "arch",
        "agent_version",
        "boot_id",
        "reboot_required",
        "hostname",
    }
    assert Path(rig.paths.credential).read_text() == CREDENTIAL + "\n"
    assert stat.S_IMODE(os.stat(rig.paths.credential).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(rig.paths.state_dir).st_mode) == 0o700
    assert rig.state()["finished"] == [] and rig.state()["host_id"] == 7


def test_enroll_errors(rig):
    with pytest.raises(wa.AgentError):
        rig.agent().enroll("")
    rig.client.statuses = [401]
    with pytest.raises(wa.AgentError) as error:
        rig.agent().enroll("secret-token")
    assert "secret-token" not in str(error.value)
    os.unlink(rig.paths("/etc/machine-id"))
    with pytest.raises(wa.AgentError):
        rig.agent().enroll("tok")


# ---------------------------------------------------------------- limits


def test_inventory_is_truncated_to_server_limits():
    updates = [
        {"name": "n%05d" % i + "x" * 400, "current": "1" * 300, "candidate": "2", "security": False}
        for i in range(6000)
    ]
    updates.append({"name": "zzz", "current": "1", "candidate": "2", "security": True})
    inventory = {
        "updates": updates,
        "stale_services": ["u%d" % i for i in range(900)],
        "failed_units": [],
        "reboot_reasons": [],
    }
    body = wa.checkin_body({}, inventory)
    sent = json.loads(body)["inventory"]
    assert len(body) <= wa.MAX_BODY
    assert 0 < len(sent["updates"]) <= wa.MAX_UPDATES
    assert sent["updates"][0]["name"] == "zzz"
    assert len(sent["updates"][1]["name"]) == wa.MAX_NAME
    assert len(sent["stale_services"]) <= wa.MAX_UNITS


def test_result_limits():
    huge = {"output": "é" * 100000, "restarted_units": ["u" * 999] * 2000}
    limited = wa.limit_result(huge)
    assert len(limited["output"].encode()) <= wa.MAX_OUTPUT
    assert len(json.dumps(limited)) <= wa.MAX_RESULT
    assert len(json.dumps(wa.limit_result({str(i): ["\x01" * 255] * 500 for i in range(9)}))) <= (
        wa.MAX_RESULT
    )


def test_redaction_happens_before_cutting():
    text = "https://user:p@ss@host.example.com/x " + "a" * 100
    assert wa.redact(text).startswith("https://***@host.example.com/x")
    secret = "https://user:hunter2@host " + "a" * (wa.MAX_OUTPUT - 10)
    assert "hunter2" not in wa.tail(secret)


# ---------------------------------------------------------------- HTTP


@pytest.fixture
def server():
    seen = []
    reply = {"status": 200, "body": b'{"ok": true}', "headers": {}}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["Content-Length"])
            seen.append((self.path, dict(self.headers), self.rfile.read(length)))
            self.send_response(reply["status"])
            for key, value in reply["headers"].items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(reply["body"])))
            self.end_headers()
            self.wfile.write(reply["body"])

        do_GET = do_POST

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % httpd.server_port, seen, reply
    httpd.shutdown()
    httpd.server_close()


def test_http_post(server):
    url, seen, reply = server
    client = wa.HttpClient(url + "/base/")
    assert client.post("/v1/x", b"{}", CREDENTIAL) == (200, {"ok": True})
    path, headers, body = seen[0]
    assert path == "/base/v1/x" and body == b"{}"
    assert headers["Authorization"] == "Bearer " + CREDENTIAL
    assert headers["Content-Length"] == "2"
    reply["body"] = b"not json"
    assert client.post("/v1/x", b"{}") == (200, None)
    assert "Authorization" not in seen[1][1]


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_http_refuses_redirects(server, status):
    url, seen, reply = server
    reply.update(status=status, headers={"Location": url + "/elsewhere"})
    with pytest.raises(wa.TransportError) as error:
        wa.HttpClient(url).post("/v1/x", b"{}", CREDENTIAL)
    assert "redirect" in str(error.value)
    assert [entry[0] for entry in seen] == ["/v1/x"]


def test_http_caps_response(server):
    url, _, reply = server
    reply["body"] = b"a" * (wa.MAX_RESPONSE + 10)
    with pytest.raises(wa.TransportError):
        wa.HttpClient(url).post("/v1/x", b"{}")


def test_http_errors_do_not_leak_the_credential():
    client = wa.HttpClient("http://127.0.0.1:1")
    for credential in (CREDENTIAL, "bad\r\nsecret"):
        with pytest.raises(wa.TransportError) as error:
            client.post("/v1/x", b"{}", credential)
        assert "secret" not in str(error.value)


@pytest.mark.parametrize(
    "url",
    [
        "http://tower.example.com",
        "ftp://tower.example.com",
        "https://user:pw@tower.example.com",
        "https://tower.example.com/?x=1",
        "https://tower.example.com:99999",
        "https://",
        "https://a b",
        None,
    ],
)
def test_server_url_rejected(url):
    with pytest.raises(wa.AgentError):
        wa.validate_server_url(url)


@pytest.mark.parametrize(
    "url", ["https://tower.example.com:8443/api", "http://localhost:8000", "http://[::1]:1"]
)
def test_server_url_accepted(url):
    wa.validate_server_url(url)


def test_tls_context_verifies():
    connection = wa.HttpClient("https://tower.example.com")._connect()
    assert connection._context.verify_mode == ssl.CERT_REQUIRED
    assert connection._context.check_hostname


# ---------------------------------------------------------------- config, CLI, processes


def test_configure_merges_and_protects(tmp_path):
    paths = wa.Paths(str(tmp_path))
    wa.configure(paths, "https://a.example.com")
    config = wa.load_config(paths)
    assert config["allow_actions"] == wa.DEFAULT_ACTIONS
    assert stat.S_IMODE(os.stat(paths.config).st_mode) == 0o600
    data = json.loads(Path(paths.config).read_text())
    data["never_restart"] = ["db"]
    Path(paths.config).write_text(json.dumps(data))
    wa.configure(paths, allow_reboot=True)
    config = wa.load_config(paths)
    assert config["never_restart"] == ["db"] and "reboot" in config["allow_actions"]
    assert config["server_url"] == "https://a.example.com"
    with pytest.raises(wa.AgentError):
        wa.configure(paths, "http://remote.example.com")
    assert wa.load_config(paths)["server_url"] == "https://a.example.com"


@pytest.mark.parametrize(
    "data",
    [
        "[]",
        "{",
        '{"server_url": "https://a.example.com", "allow_actions": "reboot"}',
        '{"server_url": "https://a.example.com", "inventory_interval_seconds": 1}',
        '{"server_url": "https://a.example.com", "ca_file": 1}',
    ],
)
def test_invalid_config(tmp_path, data):
    paths = wa.Paths(str(tmp_path))
    os.makedirs(os.path.dirname(paths.config))
    Path(paths.config).write_text(data)
    with pytest.raises(wa.AgentError):
        wa.load_config(paths)


def test_cli(tmp_path, capsys, monkeypatch):
    paths = wa.Paths(str(tmp_path))
    assert wa.main(["configure", "--server-url", "https://a.example.com"], paths) == 0
    assert wa.main(["run"], paths) == 1
    assert "not enrolled" in capsys.readouterr().err
    wa.atomic_write(paths.credential, "abc\n")
    monkeypatch.setattr(sys, "stdin", io.StringIO("tok\n"))
    assert wa.main(["enroll"], paths) == 1
    assert "already enrolled" in capsys.readouterr().err


def test_lock_is_exclusive(tmp_path):
    paths = wa.Paths(str(tmp_path))
    with wa.exclusive_lock(paths):
        with pytest.raises(wa.AgentError):
            with wa.exclusive_lock(paths):
                pass


def test_run_command():
    result = wa.run_command(["env"], 10, {"EXTRA": "1"})
    assert (
        result.returncode == 0 and "EXTRA=1" in result.stdout and "LC_ALL=C.UTF-8" in result.stdout
    )
    assert wa.run_command(["/nonexistent"], 1).returncode == 127
    slow = wa.run_command(["sleep", "30"], 0.2, grace=5)
    assert slow.timed_out and slow.returncode == -signal.SIGTERM
    stubborn = wa.run_command(["sh", "-c", "trap '' TERM; sleep 30"], 0.2, grace=0.2)
    assert stubborn.timed_out and stubborn.returncode == -signal.SIGKILL


def test_sigterm_is_deferred_during_transactions():
    done = []
    with pytest.raises(SystemExit):
        with wa.defer_sigterm():
            os.kill(os.getpid(), signal.SIGTERM)
            done.append(True)
    assert done


def test_python38_syntax():
    source = Path(wa.__file__).read_text()
    ast.parse(source, feature_version=(3, 8))
    assert "removeprefix" not in source and "removesuffix" not in source


# ---------------------------------------------------------------- a reboot that does not help


def reboot_and_boot(rig, task_id, boot, make=reboot_task):
    """Run a reboot-capable task and, if it rebooted, the post-boot run. Return its result."""
    rig.system.calls.clear()
    rig.client.tasks = [make(task_id=task_id)]
    rig.run()
    rebooted = bool(rig.system.ran("systemctl reboot"))
    if rebooted:
        rig.write("/proc/sys/kernel/random/boot_id", boot + "\n")
        rig.run()
    return rebooted, rig.client.results()[-1]


def test_reason_surviving_a_reboot_does_not_reboot_again(rig):
    rig.write("/run/reboot-required", "")  # stays set across the reboot
    rebooted, result = reboot_and_boot(rig, 1, "boot-2")
    assert rebooted and result["status"] == "succeeded"
    rebooted, result = reboot_and_boot(rig, 2, "boot-3")
    assert not rebooted
    assert result["status"] == "succeeded"
    assert result["result"]["reboot_skipped"].startswith("a previous reboot did not clear: ")
    # The tower is still told the truth.
    assert result["result"]["reboot_required"] is True
    assert rig.client.checkins()[-1]["facts"]["reboot_required"] is True


def test_a_new_reason_allows_another_reboot(rig):
    rig.write("/run/reboot-required", "")
    reboot_and_boot(rig, 1, "boot-2")
    rig.process(11, "dbus.service")
    assert reboot_and_boot(rig, 2, "boot-3")[0]


def test_a_reason_that_went_away_is_forgotten(rig):
    rig.write("/run/reboot-required", "")
    reboot_and_boot(rig, 1, "boot-2")
    os.unlink(rig.paths("/run/reboot-required"))
    rig.run()  # an ordinary heartbeat notices
    assert rig.state()["unresolved_reboot_reasons"] == []
    rig.write("/run/reboot-required", "")
    assert reboot_and_boot(rig, 2, "boot-3")[0]


def test_explicit_reboot_task_ignores_the_history(rig):
    rig.write("/run/reboot-required", "")
    reboot_and_boot(rig, 1, "boot-2")
    assert reboot_and_boot(rig, 2, "boot-3", make=lambda task_id: task("reboot", task_id=task_id))[
        0
    ]


def test_new_kernel_is_a_new_reason_even_if_needs_restarting_is_stuck(rig):
    required = wa.CmdResult(1, "Reboot is required to fully utilize these updates.\n")
    host = dnf_system(rig, needs=required)
    rig.system.overrides["rpm -q --qf"] = ok("6.1.0-27-amd64\n6.1.0-30-amd64\n")
    assert any("6.1.0-30" in reason for reason in host.reboot_reasons())


def test_invalid_reboot_history_is_corrupt_state(rig):
    Path(rig.paths.state).write_text('{"unresolved_reboot_reasons": 1}')
    rig.run()
    assert os.path.exists(rig.paths.state + ".corrupt")


# ---------------------------------------------------------------- units that must not restart


@pytest.mark.parametrize(
    "name",
    "networking ifup@eth0 network dhclient dhclient@eth0 dhcpcd wpa_supplicant@wlan0 iwd connman "
    "wickedd openvswitch-switch ovs-vswitchd wg-quick@wg0 openvpn@office kubelet k3s-agent crio "
    "lxd incus lxc-net virtqemud iscsid multipathd".split(),
)
def test_network_and_container_units_are_protected(rig, name):
    assert wa.Host(rig.paths, rig.system).is_protected(name + ".service")


def test_unit_refusing_manual_stop_becomes_a_reboot_reason(rig):
    rig.process(10, "auditd.service")
    rig.process(11, "nginx.service")
    rig.system.overrides["RefuseManualStop -- auditd.service"] = ok("RefuseManualStop=yes\n")
    rig.client.tasks = [task()]
    rig.run()
    inventory = rig.client.checkins()[0]["inventory"]
    assert inventory["stale_services"] == ["nginx.service"]
    assert any("auditd.service" in reason for reason in inventory["reboot_reasons"])
    assert not rig.system.ran("try-restart -- auditd")
    assert rig.system.ran("try-restart -- nginx")


def test_installer_usage_warns_about_never_restart():
    script = Path(wa.__file__).with_name("install.sh")
    text = subprocess.run(
        ["sh", str(script), "--help"], capture_output=True, text=True, check=True
    ).stdout
    assert "never_restart" in text and "reboot" in text.split("never_restart", 1)[1]


# ---------------------------------------------------------------- interrupted transactions


def test_apt_repairs_unmet_dependencies_left_by_a_power_cut(rig):
    rig.system.overrides["--configure"] = wa.CmdResult(1, "dependency problems")
    error, _, count = rig.agent().host.backend().upgrade("all")
    assert error is None and count == 5
    commands = [" ".join(call) for call in rig.system.calls]
    repair = next(i for i, command in enumerate(commands) if " -f install" in command)
    assert "--no-remove" in commands[repair]
    # Fresh indexes first: the half-installed versions may have been superseded.
    assert any(command.endswith(" update") for command in commands[:repair])


def test_apt_repair_failure_is_reported(rig):
    rig.system.overrides["--configure"] = wa.CmdResult(1, "dependency problems")
    rig.system.overrides["-f install"] = wa.CmdResult(100, "cannot fix")
    error, output, _ = rig.agent().host.backend().upgrade("all")
    assert error == "could not repair the interrupted package state (exit 100)"
    assert "cannot fix" in output
    assert not rig.system.ran("--with-new-pkgs")
