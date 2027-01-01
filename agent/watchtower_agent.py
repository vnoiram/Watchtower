#!/usr/bin/env python3
"""Watchtower host agent: pulls a closed set of patch tasks from the tower and runs them."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import fnmatch
import getpass
import http.client
import ipaddress
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

AGENT_VERSION = "0.1.0"
OWN_UNIT = "watchtower-agent.service"

TASK_TYPES = ("refresh_inventory", "apply_patches", "restart_services", "reboot")
KNOWN_ACTIONS = ("apply_patches", "restart_services", "reboot")
DEFAULT_ACTIONS = ["apply_patches", "restart_services"]
DEFAULT_INVENTORY_INTERVAL = 21600
INVENTORY_RETRY_SECONDS = 1800

PROTECTED_UNITS = (
    "dbus*",
    "systemd-*",
    "user@*",
    "getty@*",
    "serial-getty@*",
    "console-getty",
    "display-manager",
    "gdm*",
    "sddm",
    "lightdm",
    "NetworkManager",
    "docker",
    "containerd",
    "podman*",
    "libvirtd",
    "watchtower-agent",
    # Restarting these can cut the host off the network or take its workloads down.
    "networking",
    "ifup@*",
    "network",
    "dhclient*",
    "dhcpcd*",
    "wpa_supplicant*",
    "iwd",
    "connman",
    "wicked*",
    "openvswitch*",
    "ovs-*",
    "wg-quick@*",
    "openvpn*",
    "kubelet",
    "k3s*",
    "crio",
    "lxd*",
    "incus*",
    "lxc*",
    "virtqemud",
    "iscsid",
    "multipathd",
)

MAX_BODY = 1024 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_UPDATES = 5000
MAX_UNITS = 500
MAX_RESULT = 256 * 1024
MAX_OUTPUT = 8 * 1024
MAX_NAME = 255
MAX_FACT = 100
MAX_ERROR = 2000
MAX_FINISHED = 100
HTTP_TIMEOUT = 30

REFRESH_TIMEOUT = 900
UPGRADE_TIMEOUT = 7200
QUERY_TIMEOUT = 300
RESTART_TIMEOUT = 120
TERM_GRACE = 60
REBOOT_WAIT = 900
BOOT_SETTLE = 180
LOCK_ATTEMPTS = 10
LOCK_WAIT = 30

COMMAND_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C.UTF-8",
    "HOME": "/root",
}

CREDENTIAL_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,256}\Z")
TASK_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}\Z")
USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s'\"]*@")


class AgentError(Exception):
    pass


class TransportError(AgentError):
    pass


def log(message):
    print("watchtower-agent: " + redact(str(message)), file=sys.stderr, flush=True)


def redact(text):
    return USERINFO_RE.sub(r"\1***@", text)


def tail(text, limit=MAX_OUTPUT):
    # Redact first: cutting could otherwise strip the scheme and leave a password behind.
    data = redact(text).encode("utf-8", "replace")[-limit:]
    return data.decode("utf-8", "ignore")


# ---------------------------------------------------------------- files


class Paths:
    def __init__(self, root="/"):
        self.root = root

    def __call__(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    @property
    def config(self):
        return self("/etc/watchtower-agent/config.json")

    @property
    def state_dir(self):
        return self("/var/lib/watchtower-agent")

    @property
    def credential(self):
        return os.path.join(self.state_dir, "credential")

    @property
    def state(self):
        return os.path.join(self.state_dir, "state.json")

    @property
    def lock(self):
        return os.path.join(self.state_dir, "lock")


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return default


def atomic_write(path, data, mode=0o600):
    directory = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def ensure_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


# ---------------------------------------------------------------- state


def fresh_state():
    return {
        "host_id": None,
        "running": None,
        "pending": None,
        "finished": [],
        "unresolved_reboot_reasons": [],
        "lost": False,
        "inventory_at": None,
        "inventory_tried_at": None,
        "inventory_due": False,
    }


def valid_task_id(value):
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 0 <= value < 2**63
    return isinstance(value, str) and TASK_ID_RE.match(value) is not None


def parse_state(text):
    """Return a validated state dict, raising ValueError for anything unexpected."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("state is not an object")
    state = fresh_state()
    state.update(data)
    running = state["running"]
    if running is not None:
        if not (
            isinstance(running, dict)
            and valid_task_id(running.get("id"))
            and isinstance(running.get("task_type"), str)
            and running.get("phase") in ("executing", "rebooting")
            and isinstance(running.get("boot_id"), str)
            and isinstance(running.get("failed_before"), list)
            and all(isinstance(unit, str) for unit in running["failed_before"])
            and isinstance(running.get("since"), (int, float))
            and isinstance(running.get("result"), dict)
        ):
            raise ValueError("invalid running task")
    pending = state["pending"]
    if pending is not None:
        if not (
            isinstance(pending, dict)
            and valid_task_id(pending.get("id"))
            and pending.get("status") in ("succeeded", "failed")
            and isinstance(pending.get("result"), dict)
        ):
            raise ValueError("invalid pending result")
    if not isinstance(state["finished"], list):
        raise ValueError("invalid finished list")
    unresolved = state["unresolved_reboot_reasons"]
    if not isinstance(unresolved, list) or not all(isinstance(item, str) for item in unresolved):
        raise ValueError("invalid unresolved reboot reasons")
    for key in ("inventory_at", "inventory_tried_at"):
        if state[key] is not None and not isinstance(state[key], (int, float)):
            raise ValueError("invalid " + key)
    return state


def load_state(paths):
    try:
        with open(paths.state, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return fresh_state()
    try:
        return parse_state(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        log("state file is corrupt, moving it aside: %s" % type(exc).__name__)
    atomic_write(paths.state + ".corrupt", raw.decode("utf-8", "replace"))
    # The replacement is written in one step so the "lost" marker cannot go missing.
    state = fresh_state()
    state["lost"] = True
    save_state(paths, state)
    return state


def save_state(paths, state):
    atomic_write(paths.state, json.dumps(state))


# ---------------------------------------------------------------- config


def validate_server_url(url):
    if not isinstance(url, str) or any(ch.isspace() or ord(ch) < 33 for ch in url):
        raise AgentError("server_url is invalid")
    parts = urllib.parse.urlsplit(url)
    try:
        parts.port
    except ValueError:
        raise AgentError("server_url has an invalid port") from None
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise AgentError("server_url must be a plain URL without credentials or query")
    if parts.scheme == "https":
        return parts
    if parts.scheme == "http" and is_loopback(parts.hostname):
        return parts
    raise AgentError("server_url must use https (http is allowed for loopback only)")


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_config(paths):
    try:
        with open(paths.config, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise AgentError("cannot read config: %s" % type(exc).__name__) from None
    if not isinstance(data, dict):
        raise AgentError("config must be a JSON object")
    config = {
        "server_url": data.get("server_url"),
        "ca_file": data.get("ca_file"),
        "allow_actions": data.get("allow_actions", DEFAULT_ACTIONS),
        "never_restart": data.get("never_restart", []),
        "inventory_interval_seconds": data.get(
            "inventory_interval_seconds", DEFAULT_INVENTORY_INTERVAL
        ),
    }
    validate_server_url(config["server_url"])
    for key in ("allow_actions", "never_restart"):
        value = config[key]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise AgentError(key + " must be a list of strings")
    if config["ca_file"] is not None and not isinstance(config["ca_file"], str):
        raise AgentError("ca_file must be a string")
    interval = config["inventory_interval_seconds"]
    if isinstance(interval, bool) or not isinstance(interval, int) or interval < 300:
        raise AgentError("inventory_interval_seconds must be an integer >= 300")
    return config


def configure(paths, server_url=None, ca_file=None, allow_reboot=False):
    """Create or update the config file, keeping every setting that was not given."""
    data = {}
    if os.path.exists(paths.config):
        try:
            with open(paths.config, encoding="utf-8") as handle:
                data = json.load(handle)
        except ValueError:
            raise AgentError("existing config is not valid JSON; fix or remove it") from None
        if not isinstance(data, dict):
            raise AgentError("existing config is not a JSON object")
    if server_url is not None:
        data["server_url"] = server_url
    if ca_file is not None:
        data["ca_file"] = ca_file
    data.setdefault("allow_actions", list(DEFAULT_ACTIONS))
    data.setdefault("never_restart", [])
    data.setdefault("inventory_interval_seconds", DEFAULT_INVENTORY_INTERVAL)
    if allow_reboot and "reboot" not in data["allow_actions"]:
        data["allow_actions"] = data["allow_actions"] + ["reboot"]
    validate_server_url(data.get("server_url"))
    ensure_dir(os.path.dirname(paths.config))
    atomic_write(paths.config, json.dumps(data, indent=2) + "\n")
    load_config(paths)


# ---------------------------------------------------------------- HTTP


class HttpClient:
    """Minimal JSON POST client. http.client never follows redirects or uses env proxies."""

    def __init__(self, server_url, ca_file=None):
        self.parts = validate_server_url(server_url)
        self.ca_file = ca_file

    def _connect(self):
        host, port = self.parts.hostname, self.parts.port
        if self.parts.scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=HTTP_TIMEOUT)
        context = ssl.create_default_context(cafile=self.ca_file)
        return http.client.HTTPSConnection(host, port, timeout=HTTP_TIMEOUT, context=context)

    def post(self, path, body, credential=None):
        """Return (status, parsed JSON or None). body is already encoded JSON."""
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "User-Agent": "watchtower-agent/" + AGENT_VERSION,
        }
        if credential is not None:
            if not CREDENTIAL_RE.match(credential):
                raise TransportError("stored credential is malformed")
            headers["Authorization"] = "Bearer " + credential
        connection = None
        try:
            connection = self._connect()
            connection.request("POST", self.parts.path.rstrip("/") + path, body, headers)
            response = connection.getresponse()
            status = response.status
            if 300 <= status < 400:
                raise TransportError("refusing redirect (HTTP %d)" % status)
            deadline = time.monotonic() + HTTP_TIMEOUT
            chunks, size = [], 0
            while True:
                chunk = response.read1(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise TransportError("response too large")
                if time.monotonic() > deadline:
                    raise TransportError("response timed out")
        except TransportError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            # Only the class name: messages from http.client can quote header values.
            raise TransportError("request failed: %s" % type(exc).__name__) from None
        finally:
            if connection is not None:
                connection.close()
        try:
            return status, json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError):
            return status, None


# ---------------------------------------------------------------- commands


class CmdResult:
    def __init__(self, returncode, stdout="", stderr="", timed_out=False):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out

    @property
    def output(self):
        note = "\n[timed out]" if self.timed_out else ""
        return self.stdout + self.stderr + note


def run_command(argv, timeout, env=None, grace=TERM_GRACE):
    full_env = dict(COMMAND_ENV)
    full_env.update(env or {})
    # Temporary files, not pipes: daemons spawned by maintainer scripts may keep them open.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                env=full_env,
                start_new_session=True,
            )
        except OSError as exc:
            return CmdResult(127, "", "cannot run %s: %s" % (argv[0], exc.strerror))
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        texts = []
        for handle in (out, err):
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - 16 * 1024 * 1024))
            texts.append(handle.read().decode("utf-8", "replace"))
    return CmdResult(process.returncode, texts[0], texts[1], timed_out)


@contextlib.contextmanager
def defer_sigterm():
    """Let a package transaction finish before honouring SIGTERM."""
    received = []
    try:
        previous = signal.signal(signal.SIGTERM, lambda *_: received.append(True))
    except ValueError:  # not the main thread
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)
    if received:
        raise SystemExit("terminated")


def checked(result, what):
    if result.returncode != 0 or result.timed_out:
        raise AgentError(
            "%s failed (exit %s): %s" % (what, result.returncode, tail(result.output, 500))
        )
    return result


# ---------------------------------------------------------------- package backends

INST_RE = re.compile(
    r"^Inst (?P<name>\S+)(?: \[(?P<current>[^\]]*)\])? "
    r"\((?P<candidate>\S+)(?P<origins>[^)]*?)(?: \[[^\]]*\])?\)"
)


def is_security_origin(origins):
    for origin in origins.split(","):
        origin = origin.strip()
        if origin.startswith("Debian-Security:") or origin.endswith("-security"):
            return True
    return False


def parse_apt_simulation(text):
    """Upgrades of installed packages only; newly pulled-in packages are left out."""
    updates = []
    for line in text.splitlines():
        match = INST_RE.match(line)
        if not match or match.group("current") is None:
            continue
        updates.append(
            {
                "name": match.group("name"),
                "current": match.group("current"),
                "candidate": match.group("candidate"),
                "security": is_security_origin(match.group("origins")),
            }
        )
    return updates


def parse_apt_policy(text):
    """Map package -> newest version from a security suite that is newer than the installed one."""
    found = {}
    name = candidate = version = None
    reachable = False
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            name, candidate, version, reachable = line[:-1], None, None, False
        elif line.startswith("  Candidate: "):
            candidate = line.split(": ", 1)[1].strip()
        elif line.startswith(" ***"):
            name = None
        elif name is None:
            continue
        elif re.match(r" {5}\S+ -?\d+", line):
            version = line.split()[0]
            # Versions listed above the candidate are pinned away.
            reachable = reachable or version == candidate
        elif reachable and line.startswith("        "):
            tokens = line.split()
            if len(tokens) >= 3 and tokens[2].split("/")[0].endswith("-security"):
                found.setdefault(name, version)
    return found


class AptBackend:
    name = "apt"
    ENV = {
        "DEBIAN_FRONTEND": "noninteractive",
        "NEEDRESTART_SUSPEND": "1",
        "APT_LISTCHANGES_FRONTEND": "none",
    }
    INSTALL_OPTIONS = [
        "-y",
        "--no-remove",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "DPkg::Lock::Timeout=300",
    ]

    def __init__(self, run, sleep=time.sleep):
        self.run = run
        self.sleep = sleep

    def _apt(self, args, timeout):
        return self.run(["apt-get"] + args, timeout, self.ENV)

    def refresh(self):
        # Without Error-Mode=any, apt-get update exits 0 when repositories are unreachable.
        for attempt in range(LOCK_ATTEMPTS):
            result = self._apt(
                ["-q", "-o", "APT::Update::Error-Mode=any", "update"], REFRESH_TIMEOUT
            )
            # The index lock has no apt timeout option, and apt-daily can be holding it.
            if result.returncode == 0 or "Could not get lock" not in result.output:
                break
            if attempt < LOCK_ATTEMPTS - 1:
                self.sleep(LOCK_WAIT)
        checked(result, "apt-get update")
        if "Failed to fetch" in result.output:
            raise AgentError("apt-get update could not fetch every index")

    def pending(self):
        """Updates with an extra "target" key: the version a security-only run installs."""
        result = checked(
            self._apt(["-s", "upgrade", "--with-new-pkgs"], QUERY_TIMEOUT), "apt-get -s upgrade"
        )
        updates = parse_apt_simulation(result.stdout)
        others = [item["name"] for item in updates if not item["security"]]
        older = {}
        for start in range(0, len(others), 500):
            policy = self.run(
                ["apt-cache", "policy"] + others[start : start + 500], QUERY_TIMEOUT, self.ENV
            )
            older.update(parse_apt_policy(checked(policy, "apt-cache policy").stdout))
        for item in updates:
            item["target"] = item["candidate"]
            # A newer -updates version can hide an older security fix.
            if item["name"] in older:
                item["security"] = True
                item["target"] = older[item["name"]]
        return updates

    def list_updates(self):
        self.refresh()
        return [
            {key: item[key] for key in ("name", "current", "candidate", "security")}
            for item in self.pending()
        ]

    def upgrade(self, scope):
        """Return (error or None, output, number of packages targeted)."""
        with defer_sigterm():
            configured = self.run(
                ["dpkg", "--force-confdef", "--force-confold", "--configure", "-a"],
                UPGRADE_TIMEOUT,
                self.ENV,
            )
        self.refresh()
        output = configured.output
        if configured.returncode != 0:
            # A transaction cut off midway can leave unmet dependencies that only apt resolves.
            with defer_sigterm():
                repaired = self._apt(self.INSTALL_OPTIONS + ["-f", "install"], UPGRADE_TIMEOUT)
            output += repaired.output
            if repaired.returncode != 0 or repaired.timed_out:
                error = "could not repair the interrupted package state (exit %s)"
                return error % repaired.returncode, output, 0
        updates = self.pending()
        if scope == "security":
            updates = [item for item in updates if item["security"]]
            args = ["install", "--only-upgrade"]
            args += ["%s=%s" % (item["name"], item["target"]) for item in updates]
        else:
            args = ["upgrade", "--with-new-pkgs"]
        if not updates:
            return None, output, 0
        # Naming a package on "install" marks it manual, which would break autoremove later.
        auto = set()
        if scope == "security":
            marks = checked(
                self.run(["apt-mark", "showauto"], QUERY_TIMEOUT, self.ENV), "apt-mark showauto"
            )
            auto = set(marks.stdout.split()) & {item["name"] for item in updates}
        with defer_sigterm():
            result = self._apt(self.INSTALL_OPTIONS + args, UPGRADE_TIMEOUT)
            if auto:
                marked = self.run(["apt-mark", "auto"] + sorted(auto), QUERY_TIMEOUT, self.ENV)
                if marked.returncode != 0:
                    log("could not restore automatically-installed marks")
        error = None
        if result.returncode != 0 or result.timed_out:
            error = "package upgrade failed (exit %s)" % result.returncode
        return error, output + result.output, len(updates)

    def reboot_hint(self):
        return None


RPM_ARCHES = {
    "noarch",
    "x86_64",
    "i386",
    "i486",
    "i586",
    "i686",
    "aarch64",
    "armv7hl",
    "ppc64le",
    "s390x",
    "riscv64",
}


def parse_check_update(text):
    """Map "name.arch" -> available version from dnf4 or dnf5 check-update output."""
    found = {}
    tokens = []
    for line in text.splitlines():
        if line.strip().lower().startswith("obsoleting"):
            break
        words = line.split()
        if not words:
            tokens = []
            continue
        if line[0].isspace() and tokens:
            tokens += words
        else:
            tokens = words
        if "." not in tokens[0] or tokens[0].rsplit(".", 1)[1] not in RPM_ARCHES:
            tokens = []
        elif len(tokens) >= 3:
            if len(tokens) == 3 and any(ch.isdigit() for ch in tokens[1]):
                found[tokens[0]] = tokens[1]
            tokens = []
    return found


def version_key(version):
    """Approximate rpm/kernel version ordering: numbers numerically, letters after nothing."""
    return [
        (2, int(part), "") if part.isdigit() else (1, 0, part)
        for part in re.findall(r"\d+|[A-Za-z]+", version)
    ]


def newer_kernel(running, installed):
    """Newest installed kernel of the running flavour, if newer than the running one."""

    def flavour(release):
        match = re.search(r"-([a-z][a-z0-9_]*(?:-[a-z0-9_]+)*)$", release)
        return match.group(1) if match else ""

    # A running kernel we do not know (container, custom build) must not cause reboots.
    if running not in installed:
        return None
    same = [release for release in installed if flavour(release) == flavour(running)]
    newest = max(same, key=version_key)
    return newest if version_key(newest) > version_key(running) else None


class DnfBackend:
    name = "dnf"
    # Otherwise an unreachable repository is silently skipped and looks like "no updates".
    STRICT = "--setopt=*.skip_if_unavailable=False"
    # Obsoletes processing removes the replaced package.
    NO_OBSOLETES = "--setopt=obsoletes=False"

    def __init__(self, run):
        self.run = run

    def _check_update(self, extra):
        argv = ["dnf", "-q", self.STRICT, self.NO_OBSOLETES, "check-update"] + extra
        result = self.run(argv, REFRESH_TIMEOUT)
        if result.returncode not in (0, 100) or result.timed_out:
            raise AgentError(
                "dnf check-update failed (exit %s): %s"
                % (result.returncode, tail(result.output, 500))
            )
        return parse_check_update(result.stdout)

    def installed(self):
        result = checked(
            self.run(
                ["rpm", "-qa", "--qf", "%{NAME}.%{ARCH} %{EPOCH} %{VERSION}-%{RELEASE}\\n"],
                QUERY_TIMEOUT,
            ),
            "rpm -qa",
        )
        versions = {}
        for line in result.stdout.splitlines():
            words = line.split()
            if len(words) != 3:
                continue
            key, epoch, version = words
            if epoch not in ("(none)", "0"):
                version = epoch + ":" + version
            if key not in versions or version_key(version) > version_key(versions[key]):
                versions[key] = version
        return versions

    def list_updates(self):
        available = self._check_update(["--refresh"])
        if not available:
            return []
        security = self._check_update(["--security"])
        installed = self.installed()
        return [
            {
                "name": key,
                "current": installed[key],
                "candidate": candidate,
                "security": key in security,
            }
            for key, candidate in sorted(available.items())
            if key in installed
        ]

    def upgrade(self, scope):
        updates = self.list_updates()
        if scope == "security":
            updates = [item for item in updates if item["security"]]
        if not updates:
            return None, "", 0
        argv = ["dnf", "-y", self.STRICT, self.NO_OBSOLETES, "upgrade"]
        if scope == "security":
            argv.append("--security")
        with defer_sigterm():
            result = self.run(argv, UPGRADE_TIMEOUT)
        error = None
        if result.returncode != 0 or result.timed_out:
            error = "package upgrade failed (exit %s)" % result.returncode
        return error, result.output, len(updates)

    def reboot_hint(self):
        """True/False from needs-restarting, or None when it is not available."""
        # No repositories: only the rpm database matters, and dnf5 fails with --cacheonly.
        argv = ["dnf", "--disablerepo=*", "needs-restarting", "-r"]
        result = self.run(argv, QUERY_TIMEOUT)
        if result.returncode == 0:
            return False
        # A missing plugin also exits 1, so require the actual verdict.
        if result.returncode == 1 and "reboot is required" in result.output.lower():
            return True
        return None


# ---------------------------------------------------------------- host inspection


def unit_from_cgroup(text):
    """System service owning a process, from /proc/PID/cgroup content."""
    for line in text.splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3 or fields[1] not in ("", "name=systemd"):
            continue
        parts = [part for part in fields[2].split("/") if part]
        if parts and parts[0] in ("user.slice", "machine.slice"):
            return None
        for part in parts:
            if part.endswith(".service"):
                return part
    return None


def has_deleted_code(maps):
    for line in maps.splitlines():
        fields = line.split(None, 5)
        if (
            len(fields) == 6
            and "x" in fields[1]
            and fields[5].endswith(" (deleted)")
            and fields[5].startswith(("/usr/", "/lib/", "/lib64/", "/opt/"))
        ):
            return True
    return False


class Host:
    def __init__(self, paths, run, never_restart=(), uname=os.uname):
        self.paths = paths
        self.run = run
        self.never_restart = list(never_restart)
        self.uname = uname
        self.last_reasons = None

    def backend(self):
        if os.path.exists(self.paths("/usr/bin/apt-get")):
            return AptBackend(self.run)
        if os.path.exists(self.paths("/usr/bin/dnf")):
            return DnfBackend(self.run)
        raise AgentError("neither apt-get nor dnf is available")

    def has_systemd(self):
        return os.path.isdir(self.paths("/run/systemd/system"))

    def boot_id(self):
        return read_text(self.paths("/proc/sys/kernel/random/boot_id")).strip()

    def hostname(self):
        return self.uname().nodename[:MAX_NAME]

    def machine_id(self):
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            value = read_text(self.paths(path)).strip()
            if value and value != "uninitialized":
                return value[:64]
        raise AgentError("this host has no machine-id")

    def os_release(self):
        text = read_text(self.paths("/etc/os-release")) or read_text(
            self.paths("/usr/lib/os-release")
        )
        values = {}
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values[key.strip()] = value.strip().strip("\"'")
        return values

    def facts(self):
        release = self.os_release()
        uname = self.uname()
        try:
            reboot_required = bool(self.reboot_reasons())
        except (AgentError, OSError) as exc:
            log("cannot determine reboot state: %s" % exc)
            reboot_required = os.path.exists(self.paths("/run/reboot-required"))
        facts = {
            "os_id": release.get("ID", ""),
            "os_name": release.get("PRETTY_NAME") or release.get("NAME", ""),
            "os_version": release.get("VERSION_ID", ""),
            "kernel": uname.release,
            "arch": uname.machine,
            "agent_version": AGENT_VERSION,
            "boot_id": self.boot_id(),
        }
        facts = {key: value[:MAX_FACT] for key, value in facts.items()}
        facts["reboot_required"] = reboot_required
        facts["hostname"] = self.hostname()
        return facts

    def failed_units(self):
        if not self.has_systemd():
            return []
        result = checked(
            self.run(
                [
                    "systemctl",
                    "list-units",
                    "--all",
                    "--state=failed",
                    "--plain",
                    "--no-legend",
                    "--no-pager",
                ],
                QUERY_TIMEOUT,
            ),
            "systemctl list-units",
        )
        units = [line.split()[0] for line in result.stdout.splitlines() if line.split()]
        return sorted(unit for unit in units if unit != OWN_UNIT)

    def scan_stale(self):
        """Return (services running deleted code, whether PID 1 does)."""
        units, init_stale = set(), False
        if not self.has_systemd():
            return [], False
        proc = self.paths("/proc")
        for entry in os.listdir(proc):
            if not entry.isdigit():
                continue
            if not has_deleted_code(read_text(os.path.join(proc, entry, "maps"))):
                continue
            if entry == "1":
                init_stale = True
                continue
            unit = unit_from_cgroup(read_text(os.path.join(proc, entry, "cgroup")))
            if unit and unit != OWN_UNIT:
                units.add(unit)
        return sorted(units), init_stale

    def is_protected(self, unit):
        name = unit[: -len(".service")] if unit.endswith(".service") else unit
        for pattern in PROTECTED_UNITS + tuple(self.never_restart):
            if pattern.endswith(".service"):
                pattern = pattern[: -len(".service")]
            if fnmatch.fnmatchcase(name, pattern):
                return True
        # Such a unit can never be restarted, so only a reboot gets rid of the old code.
        return self.refuses_manual_stop(unit)

    def refuses_manual_stop(self, unit):
        result = self.run(["systemctl", "show", "-p", "RefuseManualStop", "--", unit], 30)
        return result.stdout.strip() == "RefuseManualStop=yes"

    def _kernel_reason(self, backend):
        running = self.uname().release
        if backend.name == "apt":
            try:
                names = os.listdir(self.paths("/boot"))
            except OSError:
                return None
            installed = [name[len("vmlinuz-") :] for name in names if name.startswith("vmlinuz-")]
        else:
            installed = []
            for package in ("kernel-core", "kernel"):
                result = self.run(
                    ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}.%{ARCH}\\n", package],
                    QUERY_TIMEOUT,
                )
                if result.returncode == 0:
                    installed += result.stdout.split()
        newest = newer_kernel(running, installed)
        return "newer kernel installed: " + newest if newest else None

    def reboot_reasons(self):
        reasons = []
        if os.path.exists(self.paths("/run/reboot-required")):
            reasons.append("reboot-required flag is set")
        backend = self.backend()
        hint = backend.reboot_hint()
        if hint:
            reasons.append("needs-restarting reports a reboot is required")
        if hint is not False:
            # Listed even beside a needs-restarting verdict: a new version is a new reason.
            kernel = self._kernel_reason(backend)
            if kernel:
                reasons.append(kernel)
        units, init_stale = self.scan_stale()
        if init_stale:
            reasons.append("PID 1 is running replaced libraries")
        reasons += [
            "protected unit uses replaced libraries: " + unit
            for unit in units
            if self.is_protected(unit)
        ]
        self.last_reasons = reasons
        return reasons

    def inventory(self):
        updates = self.backend().list_updates()
        stale = [unit for unit in self.scan_stale()[0] if not self.is_protected(unit)]
        return {
            "updates": updates,
            "stale_services": stale,
            "failed_units": self.failed_units(),
            "reboot_reasons": self.reboot_reasons(),
        }


# ---------------------------------------------------------------- payload limits


def clip(items):
    return [str(item)[:MAX_NAME] for item in items[:MAX_UNITS]]


def checkin_body(facts, inventory=None):
    """Encode a checkin, trimming the inventory until it fits the server limits."""
    if inventory is None:
        return json.dumps({"facts": facts}).encode()
    updates = sorted(inventory["updates"], key=lambda item: (not item["security"], item["name"]))
    updates = [
        {
            "name": item["name"][:MAX_NAME],
            "current": item["current"][:MAX_NAME],
            "candidate": item["candidate"][:MAX_NAME],
            "security": item["security"],
        }
        for item in updates[:MAX_UPDATES]
    ]
    trimmed = {
        "updates": updates,
        "stale_services": clip(inventory["stale_services"]),
        "failed_units": clip(inventory["failed_units"]),
        "reboot_reasons": clip(inventory["reboot_reasons"]),
    }
    while True:
        body = json.dumps({"facts": facts, "inventory": trimmed}).encode()
        if len(body) <= MAX_BODY:
            return body
        # Security updates sort first, so the tail is the least important part.
        keys = ("updates", "stale_services", "failed_units", "reboot_reasons")
        largest = max(keys, key=lambda key: len(json.dumps(trimmed[key])))
        trimmed[largest] = trimmed[largest][: len(trimmed[largest]) * 3 // 4]


def limit_result(result):
    limited = {}
    for key, value in result.items():
        if key == "output":
            value = tail(value)
        elif isinstance(value, list):
            value = clip(value)
        elif isinstance(value, str):
            value = value[:MAX_ERROR]
        limited[key] = value
    if len(json.dumps(limited)) > MAX_RESULT:
        limited = {key: value for key, value in limited.items() if not isinstance(value, list)}
        limited["truncated"] = True
    return limited


def parse_parameters(task_type, parameters):
    """Validate server-supplied parameters against the closed set; raise AgentError."""
    if task_type not in TASK_TYPES:
        raise AgentError("unknown task type")
    if parameters is None:
        parameters = {}
    if not isinstance(parameters, dict):
        raise AgentError("parameters must be an object")
    if task_type != "apply_patches":
        if parameters:
            raise AgentError("this task type takes no parameters")
        return {}
    # Omitted values fall back to the least intrusive choice.
    parsed = {"scope": "security", "restart_services": False, "reboot": "never"}
    for key, value in parameters.items():
        if key == "scope" and value in ("security", "all"):
            parsed[key] = value
        elif key == "restart_services" and isinstance(value, bool):
            parsed[key] = value
        elif key == "reboot" and value in ("never", "if_required"):
            parsed[key] = value
        else:
            raise AgentError("unknown parameter or value")
    return parsed


# ---------------------------------------------------------------- agent


class Agent:
    def __init__(
        self,
        paths,
        config,
        client,
        host,
        monotonic=time.monotonic,
        wall=time.time,
        sleep=time.sleep,
    ):
        self.paths = paths
        self.config = config
        self.client = client
        self.host = host
        self.monotonic = monotonic
        self.wall = wall
        self.sleep = sleep
        self.state = fresh_state()
        self.fresh_inventory = None

    def save(self):
        save_state(self.paths, self.state)

    def credential(self):
        value = read_text(self.paths.credential).strip()
        if not value:
            raise AgentError("not enrolled")
        return value

    # -- enrolment

    def enroll(self, token):
        if not token:
            raise AgentError("no enrollment token given")
        ensure_dir(self.paths.state_dir)
        body = json.dumps(
            {
                "token": token,
                "machine_id": self.host.machine_id(),
                "hostname": self.host.hostname(),
                "facts": self.host.facts(),
            }
        ).encode()
        status, data = self.client.post("/v1/agent/enroll", body)
        if status != 201:
            raise AgentError("enrollment refused (HTTP %d)" % status)
        credential = data.get("credential") if isinstance(data, dict) else None
        if not isinstance(credential, str) or not CREDENTIAL_RE.match(credential):
            raise AgentError("enrollment response has no usable credential")
        atomic_write(self.paths.credential, credential + "\n")
        self.state = fresh_state()
        self.state["host_id"] = data.get("host_id")
        self.save()

    # -- one timer tick

    def run(self):
        self.state = load_state(self.paths)
        credential = self.credential()
        if self.state["running"] is not None and not self.resume():
            return
        if self.state["pending"] is not None and not self.flush(credential):
            return
        task = self.checkin(credential)
        if task is not None:
            self.handle(task, credential)

    def resume(self):
        """Settle a task left over from an earlier process. False means: do nothing yet."""
        running = self.state["running"]
        if running["phase"] == "executing":
            self.finish("failed", "interrupted", running["result"])
            return True
        boot_id = self.host.boot_id()
        if boot_id and boot_id != running["boot_id"]:
            self.verify_after_boot(running)
            return True
        # CLOCK_MONOTONIC is shared by all processes of one boot.
        if self.monotonic() - running["since"] < REBOOT_WAIT:
            return False
        self.finish("failed", "reboot did not happen", running["result"])
        return True

    def verify_after_boot(self, running):
        result = running["result"]
        result["rebooted"] = True
        try:
            deadline = self.monotonic() + BOOT_SETTLE
            while self.host.has_systemd() and self.monotonic() < deadline:
                state = self.host.run(["systemctl", "is-system-running"], 30).stdout.strip()
                if state not in ("initializing", "starting"):
                    break
                self.sleep(5)
            reasons = self.host.reboot_reasons()
            # Whatever is still there was not cured by rebooting; do not loop on it.
            self.state["unresolved_reboot_reasons"] = reasons
            self.save()
            new = sorted(set(self.host.failed_units()) - set(running["failed_before"]))
        except (AgentError, OSError) as exc:
            self.finish("failed", "post-reboot verification failed: %s" % exc, result)
            return
        result["new_failed_units"] = new
        result["reboot_required"] = bool(reasons)
        result["reboot_reasons"] = reasons
        if new:
            self.finish("failed", "units failed after reboot", result)
        else:
            self.finish("succeeded", None, result)

    def finish(self, status, error, result, task_id=None):
        """Persist the outcome; it is sent afterwards, possibly by a later run."""
        if task_id is None:
            task_id = self.state["running"]["id"]
        self.state["running"] = None
        self.state["pending"] = {
            "id": task_id,
            "status": status,
            "error": redact(error)[:MAX_ERROR] if error else None,
            "result": limit_result(result),
        }
        self.state["finished"] = (self.state["finished"] + [task_id])[-MAX_FINISHED:]
        self.state["inventory_due"] = True
        self.save()

    def flush(self, credential):
        """Send the stored result. False keeps it for the next run."""
        pending = self.state["pending"]
        path = "/v1/agent/tasks/%s/result" % pending["id"]
        payload = {"status": pending["status"], "result": pending["result"]}
        if pending.get("error"):
            payload["error"] = pending["error"]
        try:
            status, _ = self.client.post(path, json.dumps(payload).encode(), credential)
            if status in (400, 413, 422):
                log("result rejected (HTTP %d), sending a minimal one" % status)
                minimal = {"status": pending["status"], "result": {"truncated": True}}
                if pending.get("error"):
                    minimal["error"] = pending["error"][:200]
                status, _ = self.client.post(path, json.dumps(minimal).encode(), credential)
        except TransportError as exc:
            log("cannot send result: %s" % exc)
            return False
        if status not in (200, 400, 404, 409, 413, 422):
            log("cannot send result: HTTP %d" % status)
            return False
        if status != 200:
            log("tower did not accept the result (HTTP %d), dropping it" % status)
        self.state["pending"] = None
        self.save()
        return True

    def forget_cleared_reasons(self, current):
        known = self.state["unresolved_reboot_reasons"]
        remaining = [reason for reason in known if reason in current]
        if remaining != known:
            self.state["unresolved_reboot_reasons"] = remaining
            self.save()

    # -- checkin

    def inventory_wanted(self):
        now = self.wall()
        tried = self.state["inventory_tried_at"]
        done = self.state["inventory_at"]
        if self.state["inventory_due"]:
            return True
        if done is not None and 0 <= now - done < self.config["inventory_interval_seconds"]:
            return False
        # Back off after a failed collection instead of refreshing on every tick.
        if tried is not None and tried != done and 0 <= now - tried < INVENTORY_RETRY_SECONDS:
            return False
        return True

    def collect_inventory(self):
        self.state["inventory_tried_at"] = self.wall()
        self.state["inventory_due"] = False
        self.save()
        inventory, self.fresh_inventory = self.fresh_inventory, None
        if inventory is not None:
            return inventory
        try:
            return self.host.inventory()
        except Exception as exc:  # the heartbeat must go out regardless
            log("inventory unavailable: %s: %s" % (type(exc).__name__, exc))
            return None

    def checkin(self, credential):
        """Heartbeat (with inventory when wanted). Return the raw task, if any."""
        inventory = self.collect_inventory() if self.inventory_wanted() else None
        self.host.last_reasons = None
        facts = self.host.facts()
        if self.host.last_reasons is not None:
            self.forget_cleared_reasons(self.host.last_reasons)
        try:
            status, data = self.client.post(
                "/v1/agent/checkin", checkin_body(facts, inventory), credential
            )
            if inventory is not None and status in (400, 413, 422):
                log("inventory rejected (HTTP %d), sending heartbeat only" % status)
                inventory = None
                status, data = self.client.post(
                    "/v1/agent/checkin", checkin_body(facts), credential
                )
        except TransportError as exc:
            log("checkin failed: %s" % exc)
            status, data = None, None
        if status != 200 or not isinstance(data, dict):
            if status is not None:
                log("checkin failed (HTTP %d)" % status)
            return None
        if inventory is not None:
            self.state["inventory_at"] = self.state["inventory_tried_at"]
        elif (
            data.get("inventory_requested") is True
            # Unequal means the last attempt failed; leave that to the back-off.
            and self.state["inventory_tried_at"] == self.state["inventory_at"]
        ):
            self.state["inventory_due"] = True
        task = data.get("task")
        if self.state["lost"]:
            # The tower may be resending a task that already ran before the state was lost.
            self.state["lost"] = False
            if isinstance(task, dict) and valid_task_id(task.get("id")):
                self.finish(
                    "failed", "agent state was lost; task not executed", {}, task_id=task["id"]
                )
                self.flush(credential)
                return None
        self.save()
        return task if isinstance(task, dict) else None

    # -- tasks

    def handle(self, task, credential):
        received = self.monotonic()
        task_id = task.get("id")
        if not valid_task_id(task_id):
            log("ignoring a task with an invalid id")
            return
        if task_id in self.state["finished"]:
            self.finish("failed", "task was already handled", {}, task_id=task_id)
            self.flush(credential)
            return
        within = task.get("reboot_within_seconds")
        if isinstance(within, bool) or not isinstance(within, (int, float)):
            within = 0
        task_type = task.get("task_type")
        self.state["running"] = {
            "id": task_id,
            "task_type": str(task_type)[:64],
            "phase": "executing",
            "boot_id": self.host.boot_id(),
            "since": received,
            "failed_before": [],
            "result": {},
        }
        self.save()
        result = self.state["running"]["result"]
        try:
            parameters = parse_parameters(task_type, task.get("parameters"))
            error = self.execute(task_type, parameters, result, received + within)
        except AgentError as exc:
            error = str(exc)
        except Exception as exc:  # any failure must end as a reported result
            error = "agent error: %s: %s" % (type(exc).__name__, exc)
        if self.state["running"]["phase"] == "rebooting" and error is None:
            return
        self.finish("failed" if error else "succeeded", error, result)
        if self.flush(credential):
            # Refresh the tower's view; a task in this response is resent on the next tick.
            self.checkin(credential)

    def execute(self, task_type, parameters, result, deadline):
        """Run one task, filling in result. Return an error message or None."""
        allowed = self.config["allow_actions"]
        if task_type == "refresh_inventory":
            self.fresh_inventory = self.host.inventory()
            result["pending_updates"] = len(self.fresh_inventory["updates"])
            return None
        if task_type != "reboot" and task_type not in allowed:
            return task_type + " is not allowed by local config"
        running = self.state["running"]
        running["failed_before"] = self.host.failed_units()
        self.save()
        if task_type == "reboot":
            return self.reboot(result, deadline, ["requested by task"])
        if task_type == "apply_patches":
            error, output, count = self.host.backend().upgrade(parameters["scope"])
            result["output"] = tail(output)
            result["packages"] = count
            if error:
                return error
        restart = task_type == "restart_services"
        if task_type == "apply_patches" and parameters["restart_services"]:
            if "restart_services" in allowed:
                restart = True
            else:
                result["restart_skipped"] = "restart_services is not allowed by local config"
        broken = self.restart_stale(result) if restart else []
        new = sorted(set(self.host.failed_units()) - set(running["failed_before"]))
        result["new_failed_units"] = new
        reasons = self.host.reboot_reasons()
        self.forget_cleared_reasons(reasons)
        result["reboot_required"] = bool(reasons)
        result["reboot_reasons"] = reasons
        if new or broken:
            return "units failed: " + ", ".join(sorted(set(new + broken))[:20])
        if task_type != "apply_patches" or not reasons:
            return None
        if parameters["reboot"] != "if_required":
            result["reboot_skipped"] = "the task does not permit a reboot"
            return None
        if set(reasons) <= set(self.state["unresolved_reboot_reasons"]):
            result["reboot_skipped"] = "a previous reboot did not clear: " + "; ".join(reasons)
            return None
        error = self.reboot(result, deadline, reasons)
        # Patching succeeded; a reboot we were not allowed to do is only reported.
        if "reboot_skipped" in result:
            return None
        return error

    def restart_stale(self, result):
        """try-restart stale units one by one; return those left broken."""
        units = [unit for unit in self.host.scan_stale()[0] if not self.host.is_protected(unit)]
        restarted, failed, broken = [], [], []
        for unit in units:
            outcome = self.host.run(["systemctl", "try-restart", "--", unit], RESTART_TIMEOUT)
            ok = outcome.returncode == 0 and not outcome.timed_out
            state = self.host.run(["systemctl", "is-active", "--", unit], 30).stdout.strip()
            (restarted if ok else failed).append(unit)
            # Units that merely refuse a manual restart stay active and are not a failure.
            if state in ("failed", "activating") or (not ok and state != "active"):
                broken.append(unit)
        result["restarted_units"] = restarted
        result["restart_failed_units"] = failed
        return broken

    def reboot(self, result, deadline, reasons):
        skipped = None
        if "reboot" not in self.config["allow_actions"]:
            skipped = "reboot is not allowed by local config"
        elif self.monotonic() >= deadline:
            skipped = "the reboot window has closed"
        if skipped:
            result["reboot_skipped"] = skipped
            return skipped
        running = self.state["running"]
        result["reboot_reasons"] = reasons
        running["phase"] = "rebooting"
        running["since"] = self.monotonic()
        running["result"] = limit_result(result)
        self.save()
        outcome = self.host.run(["systemctl", "reboot"], 60)
        if outcome.returncode != 0:
            running["phase"] = "executing"
            running["result"] = result
            return "reboot command failed: " + tail(outcome.output, 500)
        return None


# ---------------------------------------------------------------- CLI


@contextlib.contextmanager
def exclusive_lock(paths):
    ensure_dir(paths.state_dir)
    with open(paths.lock, "a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AgentError("another agent process is running") from None
        yield


def build_parser():
    parser = argparse.ArgumentParser(prog="watchtower_agent.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser("enroll", help="register this host (token is read from stdin)")
    enroll.add_argument("--force", action="store_true", help="replace an existing credential")
    commands.add_parser("run", help="one checkin/task cycle")
    commands.add_parser("inventory", help="print the inventory as JSON without sending it")
    config = commands.add_parser("configure", help="write the config file")
    config.add_argument("--server-url")
    config.add_argument("--ca-file")
    config.add_argument("--allow-reboot", action="store_true")
    return parser


def read_token():
    if sys.stdin.isatty():
        return getpass.getpass("Enrollment token: ").strip()
    return sys.stdin.readline().strip()


def dispatch(args, paths):
    if args.command == "inventory":
        never = load_config(paths)["never_restart"] if os.path.exists(paths.config) else []
        host = Host(paths, run_command, never)
        inventory = host.inventory()
        print(json.dumps({"facts": host.facts(), "inventory": inventory}, indent=2))
        return
    if args.command == "configure":
        configure(paths, args.server_url, args.ca_file, args.allow_reboot)
        return
    config = load_config(paths)
    client = HttpClient(config["server_url"], config["ca_file"])
    host = Host(paths, run_command, config["never_restart"])
    agent = Agent(paths, config, client, host)
    with exclusive_lock(paths):
        if args.command == "enroll":
            if read_text(paths.credential).strip() and not args.force:
                raise AgentError("already enrolled (use --force to replace the credential)")
            agent.enroll(read_token())
            log("enrolled")
        else:
            agent.run()


def main(argv=None, paths=None):
    args = build_parser().parse_args(argv)
    try:
        dispatch(args, paths or Paths())
    except AgentError as exc:
        log(exc)
        return 1
    except OSError as exc:
        log("system error: %s" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
