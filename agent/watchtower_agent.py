#!/usr/bin/env python3
"""Watchtower host agent: pulls a closed set of patch tasks from the tower and runs them."""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import fnmatch
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
import random
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ElementTree

AGENT_VERSION = "0.3.0"
OWN_UNIT = "watchtower-agent.service"
OWN_RC_SERVICE = "watchtower-agent"

TASK_TYPES = ("refresh_inventory", "apply_patches", "restart_services", "reboot", "update_agent")
KNOWN_ACTIONS = ("apply_patches", "restart_services", "reboot")
DEFAULT_ACTIONS = ["apply_patches", "restart_services"]
DEFAULT_INVENTORY_INTERVAL = 21600
INVENTORY_RETRY_SECONDS = 1800

GRANT_TYPE = "watchtower-grant"
MAX_SIGNED_PAYLOAD = 16384
MAX_GRANT_SECONDS = 400 * 86400
GRANT_CLOCK_SKEW = 86400
MAX_OPERATOR_KEYS = 5
RELEASE_TYPE = "watchtower-agent-release"
# Base64 encoded, a release still has to fit in one response.
MAX_RELEASE = 512 * 1024
TRIAL_TIMEOUT = 120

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

# Boot-time and device services that only exist under OpenRC.
# A logout during a systemd or libc upgrade can leave these failed; they say nothing about health.
SESSION_UNITS = ("user@*.service", "user-runtime-dir@*.service", "session-*.scope")
OPENRC_PROTECTED = (
    "udev*",
    "mdev*",
    "hwdrivers",
    "devfs",
    "modules",
    "modloop",
    "root",
    "localmount",
    "netmount",
    "bootmisc",
    "local",
    "elogind",
)
# Only these: "*-keyring" would also match gnome-keyring and cause a partial upgrade.
PACMAN_KEYRINGS = (
    "archlinux-keyring",
    "archlinuxarm-keyring",
    "manjaro-keyring",
    "endeavouros-keyring",
    "cachyos-keyring",
    "chaotic-keyring",
)
DAEMON_START_DELAY = 60
DAEMON_INTERVAL = 300
DAEMON_RUN_LIMIT = 3 * 3600

MAX_BODY = 1024 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_UPDATES = 5000
MAX_CVES = 2000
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
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s'\"]*@")
# The modulus of a 3072 to 8192 bit RSA key (a whole number of bytes) as lowercase hex.
OPERATOR_KEY_RE = re.compile(r"[89a-f][0-9a-f]{766,2046}[13579bdf]\Z")
BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
# DER DigestInfo prefix of a SHA-256 hash (RFC 8017).
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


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
        with os.fdopen(fd, "wb") as handle:
            handle.write(data.encode("utf-8") if isinstance(data, str) else data)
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
        "interrupted_upgrade": False,
        "hook_failed_boot": None,
        "inventory_at": None,
        "inventory_tried_at": None,
        "inventory_due": False,
        # The newest operator grant seen; older ones are refused from then on.
        "grant_issued_at": 0,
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
            and running.get("phase") in ("executing", "rebooting", "updating")
            and (running["phase"] != "updating" or isinstance(running.get("target_version"), str))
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
    if state["hook_failed_boot"] is not None and not isinstance(state["hook_failed_boot"], str):
        raise ValueError("invalid hook failure marker")
    for key in ("inventory_at", "inventory_tried_at"):
        if state[key] is not None and not isinstance(state[key], (int, float)):
            raise ValueError("invalid " + key)
    if not is_integer(state["grant_issued_at"]):
        raise ValueError("invalid grant_issued_at")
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


# ---------------------------------------------------------------- signed documents


def is_integer(value):
    return type(value) is int and 0 <= value < 2**53


def parse_operator_keys(value):
    if not (
        isinstance(value, list)
        and len(value) <= MAX_OPERATOR_KEYS
        and all(
            isinstance(key, str) and len(key) % 2 == 0 and OPERATOR_KEY_RE.match(key)
            for key in value
        )
    ):
        raise AgentError(
            "operator_keys must be a list of at most %d RSA moduli (3072 to 8192 bits, "
            "lowercase hex)" % MAX_OPERATOR_KEYS
        )
    return value


def valid_group(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 100
        and value == value.strip()
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    )


def verify_signature(keys, payload, signature):
    """RSA PKCS#1 v1.5 with SHA-256. The whole expected block is compared, never parsed."""
    info = SHA256_PREFIX + hashlib.sha256(payload).digest()
    for key in keys:
        modulus, size = int(key, 16), len(key) // 2
        value = int.from_bytes(signature, "big")
        if len(signature) != size or value >= modulus:
            continue
        expected = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
        if pow(value, 65537, modulus).to_bytes(size, "big") == expected:
            return True
    return False


def _decode_base64(value, limit, what):
    if not (isinstance(value, str) and len(value) <= (limit + 2) // 3 * 4):
        raise AgentError("the %s is missing or too large" % what)
    if not BASE64_RE.match(value):
        raise AgentError("the %s is not valid base64" % what)
    data = base64.b64decode(value)
    if len(data) > limit:
        raise AgentError("the %s is too large" % what)
    return data


def open_signed(document, keys, what):
    """The JSON of a signed document, parsed only once its signature has been verified."""
    if document is None:
        raise AgentError("the tower sent none")
    _require_keys(document, ("payload", "signature"), what)
    payload = _decode_base64(document["payload"], MAX_SIGNED_PAYLOAD, what)
    signature = _decode_base64(document["signature"], 1024, what)
    if not verify_signature(keys, payload, signature):
        raise AgentError("the signature does not match any operator key")
    try:
        return json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        raise AgentError("the %s is not valid JSON" % what) from None


def _require_type(value, kind, what):
    if not isinstance(value, dict) or value.get("type") != kind:
        raise AgentError("the signed document is not a %s" % what)


def _require_keys(value, keys, what="grant"):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise AgentError("the %s has missing or unknown fields" % what)


def _require_list(value, minimum, maximum, check):
    if not (
        isinstance(value, list)
        and minimum <= len(value) <= maximum
        and all(check(item) for item in value)
    ):
        raise AgentError("the grant has an invalid list")


def _check_window(window):
    _require_keys(window, ("days", "start_minute", "duration_minutes"))
    _require_list(window["days"], 1, 7, lambda day: is_integer(day) and day <= 6)
    start, duration = window["start_minute"], window["duration_minutes"]
    if not (is_integer(start) and start <= 1439):
        raise AgentError("the grant has an invalid start_minute")
    if not (is_integer(duration) and 1 <= duration <= 1440):
        raise AgentError("the grant has an invalid duration_minutes")
    return True


def _check_rule(rule):
    _require_keys(rule, ("actions", "scope", "windows"))
    _require_list(rule["actions"], 1, len(KNOWN_ACTIONS), lambda item: item in KNOWN_ACTIONS)
    if rule["scope"] not in ("security", "all"):
        raise AgentError("the grant has an invalid scope")
    if rule["windows"] is not None:
        _require_list(rule["windows"], 1, 20, _check_window)
    return True


def open_grant(document, keys):
    """The payload of a signed grant, once its signature and structure have been checked."""
    grant = open_signed(document, keys, "grant")
    _require_type(grant, GRANT_TYPE, "grant")
    _require_keys(grant, ("type", "groups", "issued_at", "expires_at", "rules"))
    _require_list(grant["groups"], 1, 50, valid_group)
    issued, expires = grant["issued_at"], grant["expires_at"]
    if not (
        is_integer(issued) and is_integer(expires) and 0 < expires - issued <= MAX_GRANT_SECONDS
    ):
        raise AgentError("the grant has an invalid validity period")
    _require_list(grant["rules"], 0, 20, _check_rule)
    return grant


def release_version(text):
    """Parse "x.y.z" into a tuple that compares numerically, or return None."""
    match = VERSION_RE.match(text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.groups()) if match else None


def open_release(document, keys):
    """The payload of a signed agent release, once its signature and structure have been checked."""
    release = open_signed(document, keys, "release")
    _require_type(release, RELEASE_TYPE, "release")
    _require_keys(release, ("type", "version", "sha256", "size", "issued_at"), "release")
    digest, size = release["sha256"], release["size"]
    if not (
        release_version(release["version"])
        and isinstance(digest, str)
        and SHA256_RE.match(digest)
        and is_integer(size)
        and 0 < size <= MAX_RELEASE
        and is_integer(release["issued_at"])
    ):
        raise AgentError("the release has an invalid value")
    return release


def check_content(data, release):
    if len(data) != release["size"] or hashlib.sha256(data).hexdigest() != release["sha256"]:
        raise AgentError("the agent file does not match the signed size and hash")


def window_open(window, now):
    """Half-open, UTC. The weekday (0 is Monday) is that of the day on which it starts."""
    today = int(now // 86400)
    for day in (today, today - 1):
        start = day * 86400 + window["start_minute"] * 60
        end = start + window["duration_minutes"] * 60
        # 1970-01-01 was a Thursday.
        if (day + 3) % 7 in window["days"] and start <= now < end:
            return True
    return False


def grant_denial(grant, action, now, scope=None):
    """Why the grant does not permit the action right now, or None."""
    if now >= grant["expires_at"]:
        return "the grant has expired"
    rules = [
        rule
        for rule in grant["rules"]
        if action in rule["actions"]
        and (rule["windows"] is None or any(window_open(w, now) for w in rule["windows"]))
    ]
    if not rules:
        return "no open rule permits " + action
    if scope == "all" and not any(rule["scope"] == "all" for rule in rules):
        return "no open rule permits " + action + " with scope all"
    return None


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
    return parse_config(data)


def parse_config(data):
    config = {
        "server_url": data.get("server_url"),
        "ca_file": data.get("ca_file"),
        "allow_actions": data.get("allow_actions", DEFAULT_ACTIONS),
        "never_restart": data.get("never_restart", []),
        "inventory_interval_seconds": data.get(
            "inventory_interval_seconds", DEFAULT_INVENTORY_INTERVAL
        ),
        "operator_keys": parse_operator_keys(data.get("operator_keys", [])),
        "grant_group": data.get("grant_group"),
    }
    # Half of the pair is a mistake, and ignoring it could leave the host unprotected.
    if config["operator_keys"]:
        if not valid_group(config["grant_group"]):
            raise AgentError("grant_group (1 to 100 characters) is required with operator_keys")
    elif config["grant_group"] is not None:
        raise AgentError("grant_group needs operator_keys")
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


def read_operator_key(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise AgentError("cannot read the operator key: %s" % type(exc).__name__) from None
    if not isinstance(data, dict) or set(data) != {"operator_keys"} or not data["operator_keys"]:
        raise AgentError('the operator key file must be {"operator_keys": ["..."]}')
    return parse_operator_keys(data["operator_keys"])


def configure(
    paths,
    server_url=None,
    ca_file=None,
    allow_reboot=False,
    operator_key=None,
    grant_group=None,
    allow_self_update=False,
):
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
    if operator_key is not None:
        data["operator_keys"] = read_operator_key(operator_key)
    if grant_group is not None:
        data["grant_group"] = grant_group
    data.setdefault("allow_actions", list(DEFAULT_ACTIONS))
    data.setdefault("never_restart", [])
    data.setdefault("inventory_interval_seconds", DEFAULT_INVENTORY_INTERVAL)
    if allow_reboot and "reboot" not in data["allow_actions"]:
        data["allow_actions"] = data["allow_actions"] + ["reboot"]
    if allow_self_update:
        if not data.get("operator_keys"):
            raise AgentError("--allow-self-update needs --operator-key: releases are signed")
        if "update_agent" not in data["allow_actions"]:
            data["allow_actions"] = data["allow_actions"] + ["update_agent"]
    parse_config(data)
    ensure_dir(os.path.dirname(paths.config))
    atomic_write(paths.config, json.dumps(data, indent=2) + "\n")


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


def parse_dpkg_status(text):
    """Map installed binary package -> (source package, source version) from the dpkg database."""
    found = {}
    for stanza in text.split("\n\n"):
        fields = dict(
            line.split(": ", 1)
            for line in stanza.splitlines()
            if line.startswith(("Package: ", "Status: ", "Version: ", "Source: "))
        )
        name, version = fields.get("Package"), fields.get("Version")
        if name and version and fields.get("Status", "").endswith(" installed"):
            found[name] = source_of(fields, name, version)
    return found


def source_of(fields, name, version):
    # "Source:" is left out when it equals the package, its version when that does too.
    source, _, source_version = fields.get("Source", name).partition(" ")
    return source, source_version.strip("()") or version


def parse_apt_show(text):
    """Map (binary package, version) -> (source package, source version) from "apt-cache show"."""
    found = {}
    for stanza in text.split("\n\n"):
        fields = dict(
            line.split(": ", 1)
            for line in stanza.splitlines()
            if line.startswith(("Package: ", "Version: ", "Source: "))
        )
        name, version = fields.get("Package"), fields.get("Version")
        if not name or not version:
            continue
        found.setdefault((name, version), source_of(fields, name, version))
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

    def __init__(self, run, paths=None, sleep=time.sleep):
        self.run = run
        self.paths = paths or Paths()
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
        updates = [
            {key: item[key] for key in ("name", "current", "candidate", "security")}
            for item in self.pending()
        ]
        if updates:
            self.add_sources(updates)
        return updates

    def add_sources(self, updates):
        """Advisories name source packages, which may be versioned unlike their binaries."""
        installed = parse_dpkg_status(read_text(self.paths("/var/lib/dpkg/status")))
        if not installed:
            return
        candidates = {}
        for start in range(0, len(updates), 500):
            wanted = [
                "%s=%s" % (item["name"], item["candidate"]) for item in updates[start : start + 500]
            ]
            result = self.run(["apt-cache", "show"] + wanted, QUERY_TIMEOUT, self.ENV)
            candidates.update(parse_apt_show(result.stdout))
        for item in updates:
            name = item["name"].split(":")[0]
            current = installed.get(name)
            candidate = candidates.get((name, item["candidate"]))
            if current:
                item["source"], item["source_current"] = current
            if candidate:
                item["source"], item["source_candidate"] = candidate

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


def split_nevra(text):
    """("name.arch", "[epoch:]version-release") of a package file name."""
    stem, _, arch = text.rpartition(".")
    parts = stem.rsplit("-", 2)
    if arch not in RPM_ARCHES or len(parts) != 3:
        return None
    return "%s.%s" % (parts[0], arch), "%s-%s" % (parts[1], parts[2])


def parse_updateinfo_cves(text):
    """Map "name.arch" -> CVE ids from dnf4 "updateinfo list cves"."""
    found = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) != 3 or not CVE_RE.fullmatch(words[0]):
            continue
        package = split_nevra(words[2])
        if package:
            found.setdefault(package[0], set()).add(words[0])
    return found


def parse_advisory_cves(text):
    """The same from dnf5 "advisory info --json", or None when it is something else.

    Fedora has no CVE references: the ids are only in bug titles and descriptions.
    """
    try:
        advisories = json.loads(text)
        found = {}
        for advisory in advisories.values():
            texts = [advisory.get("Title"), advisory.get("Description")]
            for reference in advisory.get("references") or []:
                texts += [reference.get("Id"), reference.get("Title")]
            cves = set(CVE_RE.findall(" ".join(str(value) for value in texts)))
            if not cves:
                continue
            for nevra in (advisory.get("collections") or {}).get("packages") or []:
                package = split_nevra(str(nevra))
                if package:
                    found.setdefault(package[0], set()).update(cves)
    except (ValueError, AttributeError, TypeError, RecursionError):
        return None
    return found


def add_cves(update, cves):
    # Newest first, so that the least likely to matter are cut.
    if cves:
        update["cves"] = sorted(cves, reverse=True)[:MAX_CVES]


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
    interrupted = False
    hook_failed = False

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
        updates = self._updates()
        if updates:
            cves = self._cves()
            for item in updates:
                add_cves(item, cves.get(item["name"]))
        return updates

    def _cves(self):
        argv = ["dnf", "-q", "advisory", "info", "--updates", "--security", "--json"]
        result = self.run(argv, QUERY_TIMEOUT)
        found = parse_advisory_cves(result.stdout) if result.returncode == 0 else None
        if found is not None:
            return found
        # dnf4 has no "advisory" command.
        result = self.run(["dnf", "-q", "updateinfo", "list", "--updates", "cves"], QUERY_TIMEOUT)
        if result.returncode != 0:
            log("CVE ids of the updates are unavailable")
            return {}
        return parse_updateinfo_cves(result.stdout)

    def _updates(self):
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
        output = ""
        if self.interrupted:
            # A transaction cut off midway leaves both versions installed, which upgrade ignores.
            check = ["dnf", "-q", "--disablerepo=*", "check", "--duplicates"]
            if self.run(check, QUERY_TIMEOUT).returncode == 1:
                argv = ["dnf", "-y", self.STRICT, "--setopt=clean_requirements_on_remove=False"]
                with defer_sigterm():
                    repaired = self.run(argv + ["remove", "--duplicates"], UPGRADE_TIMEOUT)
                output = repaired.output
                self.hook_failed = "scriptlet failed" in output
                if repaired.returncode != 0 or repaired.timed_out:
                    error = "could not repair the interrupted package state (exit %s)"
                    return error % repaired.returncode, output, 0
        updates = self._updates()
        if scope == "security":
            updates = [item for item in updates if item["security"]]
        if not updates:
            return None, output, 0
        argv = ["dnf", "-y", self.STRICT, self.NO_OBSOLETES, "upgrade"]
        if scope == "security":
            argv.append("--security")
        with defer_sigterm():
            result = self.run(argv, UPGRADE_TIMEOUT)
        error = None
        if result.returncode != 0 or result.timed_out:
            error = "package upgrade failed (exit %s)" % result.returncode
        output += result.output
        # dnf4 still exits 0 here, and an initramfs is built by such a scriptlet.
        self.hook_failed = "scriptlet failed" in output
        return error, output, len(updates)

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


def count_files(root, suffix):
    return sum(1 for _, _, names in os.walk(root) for name in names if name.endswith(suffix))


def parse_zypper_xml(text):
    # Entity declarations are the only way to make the stdlib parser expand without bound.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise AgentError("zypper output contains a document type declaration")
    try:
        return ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        raise AgentError("cannot parse zypper output") from None


def update_entry(name, current, candidate, security):
    return {"name": name, "current": current, "candidate": candidate, "security": security}


class ZypperBackend:
    name = "zypper"
    ENV = {"ZYPP_LOCK_TIMEOUT": "300"}
    # 100-103 are notices; 103 means zypper itself was updated and has to be run again.
    SUCCESS = (0, 100, 101, 102, 103)
    ATTEMPTS = 4

    def __init__(self, run, rolling=False):
        self.run = run
        self.rolling = rolling
        self.notes = {}

    def _zypper(self, args, timeout):
        return self.run(["zypper", "--non-interactive"] + args, timeout, self.ENV)

    def refresh(self):
        checked(self._zypper(["refresh"], REFRESH_TIMEOUT), "zypper refresh")

    def _xml(self, args):
        result = self._zypper(["--no-refresh", "--xmlout"] + args, QUERY_TIMEOUT)
        checked(result, "zypper " + args[0])
        return parse_zypper_xml(result.stdout)

    def pending(self):
        if self.rolling:
            return self._dist_upgrade_plan()
        updates = [
            update_entry(
                item.get("name", ""), item.get("edition-old"), item.get("edition", ""), False
            )
            for item in self._xml(["list-updates"]).iter("update")
            if item.get("kind") == "package"
        ]
        for item in self._xml(["list-patches"]).iter("update"):
            if (
                item.get("kind") != "patch"
                or item.get("category") != "security"
                or item.get("status") != "needed"
            ):
                continue
            update = update_entry(
                "patch:" + item.get("name", ""), None, item.get("edition", ""), True
            )
            issues = (
                issue.get("id", "") for issue in item.iter("issue") if issue.get("type") == "cve"
            )
            add_cves(update, {issue for issue in issues if CVE_RE.fullmatch(issue)})
            updates.append(update)
        return updates

    def _dist_upgrade_plan(self):
        """list-updates misses what dup would do, so ask dup itself."""
        root = self._xml(["dup", "--dry-run", "--no-allow-vendor-change"])
        updates, removed = [], []
        for section in root.iter("install-summary"):
            for group in section:
                for item in group.findall("solvable"):
                    if item.get("type") != "package":
                        continue
                    if group.tag == "to-remove":
                        removed.append(item.get("name", ""))
                    elif group.tag != "to-install" and group.tag != "to-reinstall":
                        # Rolling releases do not mark security fixes.
                        updates.append(
                            update_entry(
                                item.get("name", ""),
                                item.get("edition-old"),
                                item.get("edition", ""),
                                True,
                            )
                        )
        if removed:
            self.notes["removed_packages"] = removed
        return updates

    def list_updates(self):
        self.refresh()
        return self.pending()

    def upgrade(self, scope):
        self.refresh()
        updates = self.pending()
        if scope == "security":
            updates = [item for item in updates if item["security"]]
        if not updates:
            return None, "", 0
        if self.rolling:
            args = ["dup", "--no-allow-vendor-change"]
        elif scope == "security":
            # Kernel patches are flagged interactive and would otherwise be skipped silently.
            args = ["patch", "--with-interactive", "--category", "security"]
        else:
            args = ["update"]
        output = ""
        with defer_sigterm():
            for _ in range(self.ATTEMPTS):
                result = self._zypper(["--no-refresh"] + args, UPGRADE_TIMEOUT)
                output += result.output
                # 107: a %post or %posttrans scriptlet failed.
                self.hook_failed = result.returncode == 107
                if result.returncode != 103 or result.timed_out:
                    break
        error = None
        if result.timed_out or result.returncode not in self.SUCCESS:
            error = "package upgrade failed (exit %s)" % result.returncode
        elif result.returncode == 103:
            error = "zypper kept asking to be run again"
        return error, output, len(updates)

    def reboot_hint(self):
        result = self._zypper(["--no-refresh", "needs-rebooting"], QUERY_TIMEOUT)
        return {0: False, 102: True}.get(result.returncode)


PACMAN_LINE_RE = re.compile(r"^(\S+) (\S+) -> (\S+)$")


def parse_pacman_upgrades(text):
    """Lines of "pacman -Qu"; ignored packages carry a suffix and do not match."""
    matches = (PACMAN_LINE_RE.match(line) for line in text.splitlines())
    # No security information exists, so every update has to count as one.
    return [update_entry(m.group(1), m.group(2), m.group(3), True) for m in matches if m]


class PacmanBackend:
    name = "pacman"
    LOCK_POLLS = 30

    def __init__(self, run, paths, sleep=time.sleep):
        self.run = run
        self.paths = paths
        self.sleep = sleep
        self.notes = {}

    def _running(self):
        proc = self.paths("/proc")
        try:
            entries = os.listdir(proc)
        except OSError:
            return True
        return any(
            read_text(os.path.join(proc, entry, "comm")).strip() == "pacman"
            for entry in entries
            if entry.isdigit()
        )

    def _system_db(self):
        result = self.run(["pacman-conf", "DBPath"], QUERY_TIMEOUT)
        path = result.stdout.strip()
        return path if result.returncode == 0 and path.startswith("/") else "/var/lib/pacman/"

    def _private_db(self):
        """A database of our own: syncing the system one would leave a partial upgrade behind."""
        cache = self.paths("/var/cache/watchtower-agent")
        # Not below the state directory: pacman downloads as an unprivileged user.
        directory = os.path.join(cache, "pacman")
        for path in (cache, directory):
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o755)
        link = os.path.join(directory, "local")
        target = os.path.join(self._system_db(), "local")
        if not (os.path.islink(link) and os.readlink(link) == target):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(link)
            os.symlink(target, link)
        lock = os.path.join(directory, "db.lck")
        if os.path.exists(lock) and not self._running():
            os.unlink(lock)
        return directory

    def list_updates(self):
        directory = self._private_db()
        checked(
            self.run(
                ["pacman", "-Sy", "--noconfirm", "--dbpath", directory, "--logfile", "/dev/null"],
                REFRESH_TIMEOUT,
            ),
            "pacman -Sy",
        )
        result = self.run(["pacman", "-Qu", "--dbpath", directory], QUERY_TIMEOUT)
        # Exit 1 without an error message means "nothing to upgrade".
        if result.timed_out or result.returncode not in (0, 1) or "error:" in result.stderr:
            raise AgentError("pacman -Qu failed: " + tail(result.output, 500))
        return parse_pacman_upgrades(result.stdout)

    def _boot_time(self):
        for line in read_text(self.paths("/proc/stat")).splitlines():
            if line.startswith("btime "):
                return int(line.split()[1])
        return 0

    def wait_for_lock(self):
        """Return False if the system database stays locked."""
        lock = os.path.join(self.paths(self._system_db()), "db.lck")
        for _ in range(self.LOCK_POLLS):
            try:
                created = os.stat(lock).st_mtime
            except FileNotFoundError:
                return True
            # Left over from a power cut: older than this boot, and nobody is running.
            if created < self._boot_time() and not self._running():
                log("removing a database lock left over from before the last boot")
                os.unlink(lock)
                return True
            self.sleep(10)
        return False

    def upgrade(self, scope):
        updates = self.list_updates()
        if not updates:
            return None, "", 0
        if not self.wait_for_lock():
            return "the pacman database is locked", "", 0
        installed = checked(self.run(["pacman", "-Qq"], QUERY_TIMEOUT), "pacman -Qq")
        keyrings = [name for name in installed.stdout.split() if name in PACMAN_KEYRINGS]
        # One block: stopping between the sync and -Su would leave a partial upgrade.
        with defer_sigterm():
            result = self.run(
                ["pacman", "-Sy", "--needed", "--noconfirm"] + keyrings, UPGRADE_TIMEOUT
            )
            output = result.output
            if result.returncode == 0 and not result.timed_out:
                result = self.run(["pacman", "-Su", "--noconfirm"], UPGRADE_TIMEOUT)
                output += result.output
        self.notes["config_files_pending"] = count_files(self.paths("/etc"), ".pacnew")
        # pacman exits 0 when a hook fails, which may mean an unbootable initramfs.
        self.hook_failed = "error: command failed to execute correctly" in output
        error = None
        if result.returncode != 0 or result.timed_out:
            error = "package upgrade failed (exit %s)" % result.returncode
        elif self.hook_failed:
            error = "a package scriptlet or hook failed"
        return error, output, len(updates)

    def reboot_hint(self):
        return None


APK_SCRIPT_ERROR_RE = re.compile(r"^ERROR: .*: (?:script )?exited with error", re.MULTILINE)
APK_LINE_RE = re.compile(r"^(\S+?)-(\d[^-\s]*-r\d+)\s+<\s+(\S+)")


def parse_apk_version(text):
    matches = (APK_LINE_RE.match(line) for line in text.splitlines())
    return [update_entry(m.group(1), m.group(2), m.group(3), True) for m in matches if m]


def parse_apk_origins(text):
    """Map package -> the source package (origin) it was built from, from the installed db."""
    found = {}
    name = None
    for line in text.splitlines():
        if line.startswith("P:"):
            name = line[2:]
        elif line.startswith("o:") and name:
            found[name] = line[2:]
    return found


class ApkBackend:
    name = "apk"
    hook_failed = False

    def __init__(self, run, paths):
        self.run = run
        self.paths = paths
        self.notes = {}

    def _apk(self, args, timeout):
        return self.run(["apk", "--wait", "300"] + args, timeout)

    def refresh(self):
        result = self._apk(["update"], REFRESH_TIMEOUT)
        checked(result, "apk update")
        if "WARNING: updating" in result.output:
            raise AgentError("apk update could not fetch every index")

    def pending(self):
        result = checked(self._apk(["version", "-l", "<"], QUERY_TIMEOUT), "apk version")
        return parse_apk_version(result.stdout)

    def list_updates(self):
        self.refresh()
        updates = self.pending()
        origins = parse_apk_origins(read_text(self.paths("/lib/apk/db/installed")))
        for item in updates:
            if item["name"] in origins:
                item["source"] = origins[item["name"]]
        return updates

    def upgrade(self, scope):
        self.refresh()
        with defer_sigterm():
            # Reinstalls whatever an interrupted run left broken.
            fixed = self._apk(["fix", "--no-interactive"], UPGRADE_TIMEOUT)
        # apk 2 "fix" exits 0 even when a trigger such as mkinitfs fails.
        self.hook_failed = bool(APK_SCRIPT_ERROR_RE.search(fixed.output))
        hook_error = "a package scriptlet or hook failed"
        if fixed.returncode != 0 or fixed.timed_out:
            return "apk fix failed (exit %s)" % fixed.returncode, fixed.output, 0
        updates = self.pending()
        if not updates:
            return hook_error if self.hook_failed else None, fixed.output, 0
        with defer_sigterm():
            result = self._apk(["upgrade", "--no-interactive"], UPGRADE_TIMEOUT)
        self.notes["config_files_pending"] = count_files(self.paths("/etc"), ".apk-new")
        self.hook_failed = self.hook_failed or bool(APK_SCRIPT_ERROR_RE.search(result.output))
        error = None
        if result.returncode != 0 or result.timed_out:
            error = "package upgrade failed (exit %s)" % result.returncode
        elif self.hook_failed:
            error = hook_error
        return error, fixed.output + result.output, len(updates)

    def reboot_hint(self):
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
            and fields[5].startswith(("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"))
        ):
            return True
    return False


def kernel_flavour(release):
    """ "6.12.1-arch1-1" -> "arch", "6.6.63-0-lts" -> "lts"."""
    for part in reversed(release.split("-")):
        if re.search(r"[A-Za-z]", part):
            return part.rstrip("0123456789").lower()
    return ""


class Systemd:
    protected = PROTECTED_UNITS
    maps_orphans = False

    def __init__(self, paths, run):
        self.paths = paths
        self.run = run

    def available(self):
        return os.path.isdir(self.paths("/run/systemd/system"))

    def failed_units(self):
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

    def unit_resolver(self):
        def resolve(pid):
            unit = unit_from_cgroup(read_text(self.paths("/proc/%s/cgroup" % pid)))
            return None if unit == OWN_UNIT else unit, unit == OWN_UNIT

        return resolve

    def refuses_manual_stop(self, unit):
        result = self.run(["systemctl", "show", "-p", "RefuseManualStop", "--", unit], 30)
        return result.stdout.strip() == "RefuseManualStop=yes"

    def try_restart(self, unit):
        """Return (command succeeded, service left broken)."""
        outcome = self.run(["systemctl", "try-restart", "--", unit], RESTART_TIMEOUT)
        ok = outcome.returncode == 0 and not outcome.timed_out
        state = self.run(["systemctl", "is-active", "--", unit], 30).stdout.strip()
        # Units that merely refuse a manual restart stay active and are not a failure.
        return ok, state in ("failed", "activating") or (not ok and state != "active")

    def booting(self):
        state = self.run(["systemctl", "is-system-running"], 30).stdout.strip()
        return state in ("initializing", "starting")

    def reboot(self):
        return self.run(["systemctl", "reboot"], 60)


class OpenRC:
    protected = PROTECTED_UNITS + OPENRC_PROTECTED
    maps_orphans = True

    def __init__(self, paths, run):
        self.paths = paths
        self.run = run

    def available(self):
        return os.path.exists(self.paths("/run/openrc/softlevel"))

    def _states(self):
        result = checked(
            self.run(["rc-status", "-C", "-f", "ini", "sysinit", "boot", "default"], QUERY_TIMEOUT),
            "rc-status",
        )
        states = {}
        for line in result.stdout.splitlines():
            name, sep, state = line.partition("=")
            if sep:
                states[name.strip()] = state.strip()
        return states

    def failed_units(self):
        # A service that failed to start is only "stopped", so enabled ones count too.
        failed = {
            name
            for name, state in self._states().items()
            if state.startswith(("crashed", "stopped", "failed"))
        }
        crashed = self.run(["rc-status", "-C", "--crashed"], QUERY_TIMEOUT)
        # Exit 1 without output means that nothing crashed.
        if crashed.timed_out or crashed.returncode not in (0, 1):
            raise AgentError("rc-status --crashed failed")
        failed.update(crashed.stdout.split())
        return sorted(failed - {OWN_RC_SERVICE})

    def _pidfiles(self):
        """Map pid -> service from what start-stop-daemon and supervise-daemon recorded."""
        found = {}
        daemons = self.paths("/run/openrc/daemons")
        options = self.paths("/run/openrc/options")
        for service in _listdir(daemons):
            for entry in _listdir(os.path.join(daemons, service)):
                for line in read_text(os.path.join(daemons, service, entry)).splitlines():
                    key, _, value = line.partition("=")
                    if key == "pidfile":
                        pid = read_text(self.paths(value)).strip()
                        if pid.isdigit():
                            found[pid] = service
        for service in _listdir(options):
            pid = read_text(os.path.join(options, service, "child_pid")).strip()
            if pid.isdigit():
                found[pid] = service
        return found

    def unit_resolver(self):
        pidfiles = self._pidfiles()

        def resolve(pid):
            seen = set()
            while pid not in seen and pid not in ("0", "1"):
                seen.add(pid)
                cgroup = read_text(self.paths("/proc/%s/cgroup" % pid))
                match = re.search(r"/openrc[./]([^/\n]+)", cgroup)
                service = match.group(1) if match else pidfiles.get(pid)
                if service:
                    return (None, True) if service == OWN_RC_SERVICE else (service, False)
                status = read_text(self.paths("/proc/%s/status" % pid))
                parent = re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)
                pid = parent.group(1) if parent else "0"
            return None, False

        return resolve

    def refuses_manual_stop(self, unit):
        return False

    def try_restart(self, unit):
        # --nodeps: restarting dependants could take protected services down with them.
        outcome = self.run(
            ["rc-service", "--ifstarted", "--nodeps", unit, "restart"], RESTART_TIMEOUT
        )
        ok = outcome.returncode == 0 and not outcome.timed_out
        status = self.run(["rc-service", unit, "status"], 30)
        return ok, status.returncode != 0

    def booting(self):
        level = self.run(["rc-status", "-r"], 30).stdout.strip()
        return level != "default" or any(
            state.startswith("starting") for state in self._states().values()
        )

    def reboot(self):
        return self.run(["reboot"], 60)


def _listdir(path):
    try:
        return os.listdir(path)
    except OSError:
        return []


class Host:
    def __init__(self, paths, run, never_restart=(), uname=os.uname, statvfs=os.statvfs):
        self.paths = paths
        self.run = run
        self.never_restart = list(never_restart)
        self.uname = uname
        self.statvfs = statvfs
        self.last_reasons = None
        self.orphans = []

    @property
    def services(self):
        if not os.path.isdir(self.paths("/run/systemd/system")):
            openrc = OpenRC(self.paths, self.run)
            if openrc.available():
                return openrc
        return Systemd(self.paths, self.run)

    def _check_supported(self, release):
        read_only = False
        if os.path.exists(self.paths("/usr/sbin/transactional-update")):
            read_only = bool(self.statvfs(self.paths.root).f_flag & os.ST_RDONLY)
        if read_only or os.path.exists(self.paths("/run/ostree-booted")):
            raise AgentError("unsupported: image-based system")
        if release.get("ID") == "nixos":
            raise AgentError("unsupported: image-based system")

    def backend(self):
        release = self.os_release()
        self._check_supported(release)
        factories = {
            "apt": (("/usr/bin/apt-get",), lambda: AptBackend(self.run, self.paths)),
            "dnf": (("/usr/bin/dnf",), lambda: DnfBackend(self.run)),
            "zypper": (
                ("/usr/bin/zypper",),
                lambda: ZypperBackend(
                    self.run,
                    release.get("ID") in ("opensuse-tumbleweed", "opensuse-slowroll"),
                ),
            ),
            "pacman": (("/usr/bin/pacman",), lambda: PacmanBackend(self.run, self.paths)),
            "apk": (("/sbin/apk", "/usr/bin/apk"), lambda: ApkBackend(self.run, self.paths)),
        }
        families = {
            "debian": "apt",
            "ubuntu": "apt",
            "fedora": "dnf",
            "rhel": "dnf",
            "centos": "dnf",
            "suse": "zypper",
            "opensuse": "zypper",
            "sles": "zypper",
            "arch": "pacman",
            "alpine": "apk",
        }
        # The distribution decides first: a foreign package tool may have been added later.
        identities = [release.get("ID", "")] + release.get("ID_LIKE", "").split()
        preferred = [families[name] for name in identities if name in families]
        for name in preferred + list(factories):
            binaries, make = factories[name]
            if any(os.path.exists(self.paths(binary)) for binary in binaries):
                return make()
        raise AgentError("no supported package manager is available")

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
        if not isinstance(self.services, OpenRC):
            raise AgentError("this host has no machine-id")
        # Alpine ships none; keep one of our own.
        own = os.path.join(self.paths.state_dir, "machine-id")
        value = read_text(own).strip()
        if not value:
            ensure_dir(self.paths.state_dir)
            value = uuid.uuid4().hex
            atomic_write(own, value + "\n")
        return value[:64]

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
        services = self.services
        return services.failed_units() if services.available() else []

    def _in_container(self, pid):
        """True only when the process is known to have a mount namespace other than PID 1's."""
        try:
            own = os.readlink(self.paths("/proc/%s/ns/mnt" % pid))
            return own != os.readlink(self.paths("/proc/1/ns/mnt"))
        except OSError:
            return False

    def scan_stale(self):
        """Return (services running deleted code, whether PID 1 does)."""
        units, orphans, init_stale = set(), set(), False
        self.orphans = []
        services = self.services
        if not services.available():
            return [], False
        resolve = services.unit_resolver()
        proc = self.paths("/proc")
        for entry in os.listdir(proc):
            if not entry.isdigit():
                continue
            if not has_deleted_code(read_text(os.path.join(proc, entry, "maps"))):
                continue
            if entry == "1":
                init_stale = True
                continue
            unit, own = resolve(entry)
            if unit:
                units.add(unit)
            elif services.maps_orphans and not own and not self._in_container(entry):
                orphans.add(read_text(os.path.join(proc, entry, "comm")).strip() or "unknown")
        self.orphans = sorted(orphans)
        return sorted(units), init_stale

    def is_protected(self, unit):
        name = unit[: -len(".service")] if unit.endswith(".service") else unit
        services = self.services
        for pattern in services.protected + tuple(self.never_restart):
            if pattern.endswith(".service"):
                pattern = pattern[: -len(".service")]
            if fnmatch.fnmatchcase(name, pattern):
                return True
        # Such a unit can never be restarted, so only a reboot gets rid of the old code.
        return services.refuses_manual_stop(unit)

    def _modules_kernel_reason(self):
        running = self.uname().release
        directory = self.paths("/lib/modules")
        installed = [
            name
            for name in _listdir(directory)
            if os.path.isdir(os.path.join(directory, name, "kernel"))
        ]
        same = [name for name in installed if kernel_flavour(name) == kernel_flavour(running)]
        if not same:
            # No packaged kernel of this flavour: a container or a custom kernel.
            return None
        newest = max(same, key=version_key)
        if running not in installed:
            return "the running kernel was replaced by " + newest
        if version_key(newest) > version_key(running):
            return "newer kernel installed: " + newest
        return None

    def _kernel_reason(self, backend):
        if backend.name in ("zypper", "pacman", "apk"):
            return self._modules_kernel_reason()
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
            tool = "zypper needs-rebooting" if backend.name == "zypper" else "needs-restarting"
            reasons.append(tool + " reports a reboot is required")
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
        reasons += ["process without a service uses replaced libraries: " + n for n in self.orphans]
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


def clip_update(item):
    clipped = {
        "name": item["name"][:MAX_NAME],
        "current": None if item["current"] is None else item["current"][:MAX_NAME],
        "candidate": item["candidate"][:MAX_NAME],
        "security": item["security"],
    }
    for key in ("source", "source_current", "source_candidate"):
        if item.get(key):
            clipped[key] = item[key][:MAX_NAME]
    if item.get("cves"):
        clipped["cves"] = item["cves"][:MAX_CVES]
    return clipped


def checkin_body(facts, inventory=None):
    """Encode a checkin, trimming the inventory until it fits the server limits."""
    if inventory is None:
        return json.dumps({"facts": facts}).encode()
    updates = sorted(inventory["updates"], key=lambda item: (not item["security"], item["name"]))
    updates = [clip_update(item) for item in updates[:MAX_UPDATES]]
    trimmed = {
        "updates": updates,
        "stale_services": clip(inventory["stale_services"]),
        "failed_units": clip(inventory["failed_units"]),
        "reboot_reasons": clip(inventory["reboot_reasons"]),
    }
    cve_limit = MAX_CVES
    while True:
        body = json.dumps({"facts": facts, "inventory": trimmed}).encode()
        if len(body) <= MAX_BODY:
            return body
        # CVE lists only serve prioritisation, so they give way before any update does.
        if cve_limit:
            cve_limit //= 4
            for item in trimmed["updates"]:
                if "cves" in item:
                    item["cves"] = item["cves"][:cve_limit]
                    if not item["cves"]:
                        del item["cves"]
            continue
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
        program=None,
    ):
        self.paths = paths
        self.program = program or os.path.abspath(__file__)
        self.config = config
        self.client = client
        self.host = host
        self.monotonic = monotonic
        self.wall = wall
        self.sleep = sleep
        self.state = fresh_state()
        self.fresh_inventory = None
        self.grant = None

    def facts(self):
        facts = self.host.facts()
        if self.config.get("operator_keys"):
            facts["grant_group"] = self.config["grant_group"]
        if self.self_update_allowed():
            facts["self_update"] = True
        return facts

    def self_update_allowed(self):
        return bool(self.config.get("operator_keys")) and (
            "update_agent" in self.config["allow_actions"]
        )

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
        # Enrolling again must not make older grants acceptable. Read before the token is spent.
        seen = load_state(self.paths)["grant_issued_at"]
        body = json.dumps(
            {
                "token": token,
                "machine_id": self.host.machine_id(),
                "hostname": self.host.hostname(),
                "facts": self.facts(),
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
        self.state["grant_issued_at"] = seen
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
        if running.get("task_type") == "update_agent":
            self.discard_download()
        if running["phase"] == "updating":
            # Whichever file is running now says whether the swap happened.
            if AGENT_VERSION == running["target_version"]:
                self.finish("succeeded", None, running["result"])
            else:
                self.finish("failed", "the new version did not take effect", running["result"])
            return True
        if running["phase"] == "executing":
            if running.get("task_type") == "apply_patches":
                self.state["interrupted_upgrade"] = True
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
            services = self.host.services
            while services.available() and self.monotonic() < deadline:
                if not services.booting():
                    break
                self.sleep(5)
            reasons = self.host.reboot_reasons()
            # Whatever is still there was not cured by rebooting; do not loop on it.
            self.state["unresolved_reboot_reasons"] = reasons
            self.save()
            new = self.new_failures(running["failed_before"])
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

    def new_failures(self, before):
        return sorted(
            unit
            for unit in set(self.host.failed_units()) - set(before)
            if not any(fnmatch.fnmatchcase(unit, pattern) for pattern in SESSION_UNITS)
        )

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
        facts = self.facts()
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
            error = self.execute(
                task_type,
                parameters,
                result,
                received + within,
                task.get("grant"),
                task.get("release"),
            )
        except AgentError as exc:
            error = str(exc)
        except Exception as exc:  # any failure must end as a reported result
            error = "agent error: %s: %s" % (type(exc).__name__, exc)
        if self.state["running"]["phase"] in ("rebooting", "updating") and error is None:
            # The outcome is only known to a later run.
            return
        self.finish("failed" if error else "succeeded", error, result)
        if self.flush(credential):
            # Refresh the tower's view; a task in this response is resent on the next tick.
            self.checkin(credential)

    def accept_grant(self, document):
        """Check everything about a grant but what it permits; raise AgentError."""
        try:
            grant = open_grant(document, self.config["operator_keys"])
            if self.config["grant_group"] not in grant["groups"]:
                raise AgentError("it is not for group " + self.config["grant_group"])
            if grant["issued_at"] > self.wall() + GRANT_CLOCK_SKEW:
                raise AgentError("it is dated in the future")
            if grant["issued_at"] < self.state["grant_issued_at"]:
                raise AgentError("a newer grant has already been seen")
        except AgentError as exc:
            raise AgentError("no valid operator grant: %s" % exc) from None
        # Remembered even when expired: a newer revocation must still retire older grants.
        if grant["issued_at"] > self.state["grant_issued_at"]:
            self.state["grant_issued_at"] = grant["issued_at"]
            self.save()
        return grant

    def denial(self, action, scope=None):
        """Why the operator does not permit the action now; None also when no key is pinned."""
        if not self.config.get("operator_keys"):
            return None
        reason = grant_denial(self.grant, action, self.wall(), scope)
        return "no valid operator grant: " + reason if reason else None

    def execute(self, task_type, parameters, result, deadline, grant=None, release=None):
        """Run one task, filling in result. Return an error message or None."""
        allowed = self.config["allow_actions"]
        if task_type == "refresh_inventory":
            self.fresh_inventory = self.host.inventory()
            result["pending_updates"] = len(self.fresh_inventory["updates"])
            return None
        if task_type == "update_agent":
            # The signature on the release is the operator's approval: no grant is needed.
            return self.update_agent(release, result)
        if self.config.get("operator_keys"):
            self.grant = self.accept_grant(grant)
        if task_type != "reboot" and task_type not in allowed:
            return task_type + " is not allowed by local config"
        running = self.state["running"]
        running["failed_before"] = self.host.failed_units()
        self.save()
        if task_type == "reboot":
            return self.reboot(result, deadline, ["requested by task"])
        if task_type == "apply_patches":
            backend = self.host.backend()
            backend.interrupted = self.state["interrupted_upgrade"]
            denied = self.denial("apply_patches", parameters["scope"])
            if denied:
                return denied
            try:
                error, output, count = backend.upgrade(parameters["scope"])
            finally:
                if getattr(backend, "hook_failed", False):
                    # Cleared by any reboot: the stored id then no longer matches.
                    self.state["hook_failed_boot"] = self.host.boot_id()
                    self.save()
            result["output"] = tail(output)
            result["packages"] = count
            result.update(getattr(backend, "notes", {}))
            if error:
                return error
            self.state["interrupted_upgrade"] = False
        restart = task_type == "restart_services"
        if task_type == "apply_patches" and parameters["restart_services"]:
            if "restart_services" in allowed:
                restart = True
            else:
                result["restart_skipped"] = "restart_services is not allowed by local config"
        if restart:
            denied = self.denial("restart_services")
            if denied and task_type == "restart_services":
                return denied
            if denied:
                result["restart_skipped"] = denied
                restart = False
        broken = self.restart_stale(result) if restart else []
        new = self.new_failures(running["failed_before"])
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
        if self.state["hook_failed_boot"] == self.host.boot_id():
            result["reboot_skipped"] = (
                "a package hook failed since the last boot; check the boot files, then reboot"
            )
            return None
        if set(reasons) <= set(self.state["unresolved_reboot_reasons"]):
            result["reboot_skipped"] = "a previous reboot did not clear: " + "; ".join(reasons)
            return None
        error = self.reboot(result, deadline, reasons)
        # Patching succeeded; a reboot we were not allowed to do is only reported.
        if "reboot_skipped" in result:
            return None
        return error

    # -- self-update

    def update_agent(self, document, result):
        """Replace this file with a newer signed release. Return an error message or None."""
        if not self.self_update_allowed():
            return "update_agent is not allowed by local config"
        try:
            release = open_release(document, self.config["operator_keys"])
        except AgentError as exc:
            return "no valid agent release: %s" % exc
        version = release["version"]
        if release_version(version) <= release_version(AGENT_VERSION):
            return "release %s is not newer than %s" % (version, AGENT_VERSION)
        result["from_version"] = AGENT_VERSION
        result["to_version"] = version
        if os.path.islink(self.program):
            return "the agent file is a symbolic link; it is not replaced"
        new = new_program_path(self.program)
        try:
            atomic_write(new, self.download(release), 0o644)
            # What is tried and installed is what has just been read back.
            with open(new, "rb") as handle:
                check_content(handle.read(), release)
            self.try_out(new, version)
            self.swap(new, version)
        finally:
            # Gone already after a successful swap.
            self.discard_download()
        return None

    def download(self, release):
        body = json.dumps({"version": release["version"]}).encode()
        status, data = self.client.post("/v1/agent/release", body, self.credential())
        if status != 200 or not isinstance(data, dict):
            raise AgentError("cannot download the release (HTTP %d)" % status)
        content = data.get("content")
        try:
            content = base64.b64decode(content, validate=True)
        except (TypeError, ValueError):
            raise AgentError("the downloaded release is not valid base64") from None
        check_content(content, release)
        return content

    def try_out(self, new, version):
        outcome = self.host.run([sys.executable, "-I", new, "trial"], TRIAL_TIMEOUT)
        if outcome.returncode == 0 and not outcome.timed_out and outcome.stdout.strip() == version:
            return
        # Whatever the new file printed must not carry the credential to the tower.
        output = outcome.output.replace(self.credential(), "***")
        raise AgentError(
            "the new version failed its trial (exit %s): %s"
            % (outcome.returncode, tail(output, 500))
        )

    def swap(self, new, version):
        with open(self.program, "rb") as handle:
            atomic_write(self.program + ".previous", handle.read(), 0o644)
        # Saved first: after the rename only the new file is left to report the outcome.
        running = self.state["running"]
        running["phase"] = "updating"
        running["target_version"] = version
        self.save()
        try:
            os.replace(new, self.program)
        except OSError:
            running["phase"] = "executing"
            raise
        # The swap has happened: a failing flush must not be reported as a failed update.
        with contextlib.suppress(OSError):
            dir_fd = os.open(os.path.dirname(self.program), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    def discard_download(self):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(new_program_path(self.program))

    def restart_stale(self, result):
        """try-restart stale units one by one; return those left broken."""
        units = [unit for unit in self.host.scan_stale()[0] if not self.host.is_protected(unit)]
        restarted, failed, broken = [], [], []
        services = self.host.services
        for unit in units:
            ok, dead = services.try_restart(unit)
            (restarted if ok else failed).append(unit)
            if dead:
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
        else:
            skipped = self.denial("reboot")
        if skipped:
            result["reboot_skipped"] = skipped
            return skipped
        running = self.state["running"]
        result["reboot_reasons"] = reasons
        running["phase"] = "rebooting"
        running["since"] = self.monotonic()
        running["result"] = limit_result(result)
        self.save()
        outcome = self.host.services.reboot()
        if outcome.returncode != 0:
            running["phase"] = "executing"
            running["result"] = result
            return "reboot command failed: " + tail(outcome.output, 500)
        return None


# ---------------------------------------------------------------- self-update


def new_program_path(program):
    return os.path.join(os.path.dirname(program), ".watchtower_agent.new")


def trial(paths):
    """Check that this file works here. Writes nothing and runs no task."""
    config = load_config(paths)
    credential = read_text(paths.credential).strip()
    if not credential:
        raise AgentError("not enrolled")
    try:
        # Not load_state(): that one moves a corrupt file aside.
        with open(paths.state, encoding="utf-8") as handle:
            parse_state(handle.read())
    except FileNotFoundError:
        pass
    except (ValueError, RecursionError):
        raise AgentError("cannot read the state file") from None
    client = HttpClient(config["server_url"], config["ca_file"])
    host = Host(paths, run_command, config["never_restart"])
    facts = Agent(paths, config, client, host).facts()
    status, data = client.post("/v1/agent/checkin", checkin_body(facts), credential)
    if status != 200 or not isinstance(data, dict):
        raise AgentError("checkin failed (HTTP %d)" % status)
    print(AGENT_VERSION)


# ---------------------------------------------------------------- daemon (OpenRC)


def run_daemon(spawn=subprocess.Popen, sleep=time.sleep):
    """Start "run" as a child every few minutes, so that one failure cannot stop the service."""
    stop = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.append(True))

    def pause(seconds):
        while seconds > 0 and not stop:
            sleep(1)
            seconds -= 1

    pause(DAEMON_START_DELAY)
    command = [sys.executable, "-I", os.path.abspath(__file__), "run"]
    while not stop:
        try:
            child = spawn(command, start_new_session=True)
        except OSError as exc:
            log("cannot start a run: %s" % exc)
        else:
            # Waited for even when stopping: it may be in the middle of a transaction.
            try:
                child.wait(DAEMON_RUN_LIMIT)
            except subprocess.TimeoutExpired:
                log("the run exceeded its time limit, terminating it")
                child.terminate()
                child.wait()
        pause(DAEMON_INTERVAL + random.randrange(60))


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
    commands.add_parser("daemon", help="run periodically, for hosts without systemd timers")
    commands.add_parser("inventory", help="print the inventory as JSON without sending it")
    commands.add_parser("trial", help="check that this file works here; used by self-updates")
    config = commands.add_parser("configure", help="write the config file")
    config.add_argument("--server-url")
    config.add_argument("--ca-file")
    config.add_argument("--allow-reboot", action="store_true")
    config.add_argument("--operator-key", metavar="FILE", help="require grants signed by this key")
    config.add_argument("--grant-group", metavar="NAME", help="the group grants must name")
    config.add_argument(
        "--allow-self-update", action="store_true", help="install releases signed by the key"
    )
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
    if args.command == "daemon":
        run_daemon()
        return
    if args.command == "configure":
        configure(
            paths,
            args.server_url,
            args.ca_file,
            args.allow_reboot,
            args.operator_key,
            args.grant_group,
            args.allow_self_update,
        )
        return
    if args.command == "trial":
        trial(paths)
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
