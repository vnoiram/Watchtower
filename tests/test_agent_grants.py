"""Signed operator grants: signing, verification and enforcement by the Linux agent.

Signing needs the openssl command line tool; the keys are generated for each test run.
"""

import json
import os
import pty
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent import watchtower_agent as wa
from scripts import operator_sign
from tests.test_agent import FakeSystem, Rig, task

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is not available")

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests/windows/grant-vectors.json").read_text())
ISSUED = 1_767_225_600  # Thursday 2026-01-01 00:00 UTC
SATURDAY = ISSUED + 2 * 86400 + 3 * 3600
BOTH = ["apply_patches", "restart_services"]
WINDOW = {"days": [5], "start_minute": 120, "duration_minutes": 180}
RULES = [
    {"actions": BOTH, "scope": "security", "windows": None},
    {"actions": [*BOTH, "reboot"], "scope": "all", "windows": [WINDOW]},
]


def new_key(path):
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]
        + ["-out", str(path)],
        check=True,
        capture_output=True,
    )
    return operator_sign.modulus_of(str(path))


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    directory = tmp_path_factory.mktemp("keys")
    paths = [directory / "operator.pem", directory / "other.pem"]
    return [(str(path), new_key(path)) for path in paths]


def payload(**changes):
    return {
        "type": "watchtower-grant",
        "groups": ["web"],
        "issued_at": ISSUED,
        "expires_at": ISSUED + 180 * 86400,
        "rules": RULES,
        **changes,
    }


@pytest.fixture(scope="module")
def signed(keys):
    cache = {}

    def sign(**changes):
        raw = json.dumps(payload(**changes)).encode()
        if raw not in cache:
            cache[raw] = operator_sign.sign(keys[0][0], raw)
        return cache[raw]

    return sign


# ---------------------------------------------------------------- verification


def test_signed_grant_is_accepted(keys, signed):
    assert wa.open_grant(signed(), [keys[0][1]]) == payload()
    assert wa.open_grant(signed(), [keys[1][1], keys[0][1]])
    assert wa.open_grant(signed(rules=[]), [keys[0][1]])["rules"] == []
    with pytest.raises(wa.AgentError, match="signature"):
        wa.open_grant(signed(), [keys[1][1]])


@pytest.mark.parametrize("case", VECTORS["rejected"], ids=lambda case: case["name"])
def test_rejected_documents(case):
    with pytest.raises(wa.AgentError, match=case["reason"]):
        wa.open_grant(case["document"], [VECTORS["modulus"]])


def test_fixed_documents_are_accepted():
    for document in [*VECTORS["documents"].values(), *VECTORS["refused"].values()]:
        assert wa.open_grant(document, [VECTORS["modulus"]])


@pytest.mark.parametrize(
    "document",
    [None, {}, [], "x", {"payload": 1, "signature": "AAAA"}, {"payload": "AAAA", "signature": []}],
)
def test_malformed_envelopes(keys, document):
    with pytest.raises(wa.AgentError):
        wa.open_grant(document, [keys[0][1]])


@pytest.mark.parametrize(
    "value",
    [None, "f" * 768, ["f" * 766], ["f" * 767], ["f" * 2050], ["F" * 768], ["f" * 767 + "e"]]
    + [["0f" + "f" * 766], [1], ["f" * 768] * 6],
)
def test_invalid_operator_keys(value):
    with pytest.raises(wa.AgentError, match="operator_keys"):
        wa.parse_operator_keys(value)


def test_windows_are_half_open_and_may_cross_midnight():
    window = {"days": [5], "start_minute": 1380, "duration_minutes": 120}
    start = ISSUED + 2 * 86400 + 23 * 3600
    assert not wa.window_open(window, start - 1)
    assert wa.window_open(window, start)
    assert wa.window_open(window, start + 7199)
    assert not wa.window_open(window, start + 7200)
    assert not wa.window_open(window, start - 86400)


def test_scope_and_union_of_rules():
    grant = payload()
    assert wa.grant_denial(grant, "apply_patches", ISSUED, "security") is None
    assert "scope all" in wa.grant_denial(grant, "apply_patches", ISSUED, "all")
    assert "reboot" in wa.grant_denial(grant, "reboot", ISSUED)
    assert wa.grant_denial(grant, "apply_patches", SATURDAY, "all") is None
    assert wa.grant_denial(grant, "reboot", SATURDAY) is None
    assert "expired" in wa.grant_denial(grant, "restart_services", grant["expires_at"])
    # "all" must come from a rule that permits patching.
    rules = [
        {"actions": ["reboot"], "scope": "all", "windows": None},
        {"actions": ["apply_patches"], "scope": "security", "windows": None},
    ]
    assert wa.grant_denial(payload(rules=rules), "apply_patches", ISSUED, "all")


# ---------------------------------------------------------------- signing tool


def test_signing_tool(keys, tmp_path, capsys):
    rules, out, public = tmp_path / "rules.json", tmp_path / "grant.json", tmp_path / "pub.json"
    rules.write_text(json.dumps(RULES))
    public.write_text(json.dumps({"operator_keys": [keys[0][1]]}))
    arguments = ["grant", "--private", keys[0][0], "--rules", str(rules)]
    arguments += ["--group", "web", "--group", "db", "--days", "180", "--out", str(out)]
    assert operator_sign.main(arguments) == 0
    grant = wa.open_grant(json.loads(out.read_text()), [keys[0][1]])
    assert grant["groups"] == ["web", "db"] and grant["rules"] == RULES
    assert grant["expires_at"] - grant["issued_at"] == 180 * 86400
    assert abs(grant["issued_at"] - time.time()) < 60
    capsys.readouterr()
    assert operator_sign.main(["show", "--public", str(public), str(out)]) == 0
    assert "signature: valid" in capsys.readouterr().out
    public.write_text(json.dumps({"operator_keys": [keys[1][1]]}))
    assert operator_sign.main(["show", "--public", str(public), str(out)]) == 1


@pytest.mark.parametrize(
    "rules,days",
    [([{"actions": ["apply_patches"], "scope": "all"}], "30"), (RULES, "401"), (RULES, "0")]
    + [([{"actions": ["shell"], "scope": "all", "windows": None}], "30")],
)
def test_signing_tool_writes_nothing_a_host_would_refuse(keys, tmp_path, rules, days):
    (tmp_path / "rules.json").write_text(json.dumps(rules))
    arguments = ["grant", "--private", keys[0][0], "--rules", str(tmp_path / "rules.json")]
    arguments += ["--group", "web", "--days", days, "--out", str(tmp_path / "grant.json")]
    assert operator_sign.main(arguments) == 1
    assert not (tmp_path / "grant.json").exists()


def on_terminal(command, answer):
    """Run on a pseudo terminal, which is where openssl asks for passphrases."""
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    output, answered = b"", 0
    while True:
        assert select.select([terminal], [], [], 120)[0], output
        try:
            chunk = os.read(terminal, 4096)
        except OSError:
            break
        if not chunk:
            break
        output += chunk
        if output.count(b"pass phrase") > answered and output.rstrip().endswith(b":"):
            answered += 1
            os.write(terminal, answer.encode() + b"\n")
    os.close(terminal)
    return os.WEXITSTATUS(os.waitpid(pid, 0)[1]), output.decode()


def test_keygen(tmp_path):
    private, public = tmp_path / "operator.pem", tmp_path / "operator-key.json"
    command = [sys.executable, str(ROOT / "scripts/operator_sign.py"), "keygen"]
    command += ["--private", str(private), "--public", str(public)]
    code, output = on_terminal(command, "test-passphrase")
    assert code == 0, output
    assert "ENCRYPTED" in private.read_text()
    assert private.stat().st_mode & 0o777 == 0o600
    assert len(wa.read_operator_key(str(public))[0]) == 768
    before = private.read_bytes(), public.read_bytes()
    code, output = on_terminal(command, "test-passphrase")
    assert code == 1 and "already exists" in output
    assert (private.read_bytes(), public.read_bytes()) == before


def test_keygen_keeps_nothing_after_a_failure(tmp_path):
    (tmp_path / "public.json").write_text("mine")
    arguments = ["keygen", "--private", str(tmp_path / "private.pem")]
    assert operator_sign.main([*arguments, "--public", str(tmp_path / "public.json")]) == 1
    assert os.listdir(tmp_path) == ["public.json"]
    assert (tmp_path / "public.json").read_text() == "mine"


# ---------------------------------------------------------------- configuration


def test_config_requires_a_complete_pair(tmp_path, keys):
    paths = wa.Paths(str(tmp_path))
    key_file = tmp_path / "operator-key.json"
    key_file.write_text(json.dumps({"operator_keys": [keys[0][1]]}))
    server = "https://tower.example.com"
    for extra in ({"operator_key": str(key_file)}, {"grant_group": "web"}):
        with pytest.raises(wa.AgentError):
            wa.configure(paths, server, **extra)
        assert not os.path.exists(paths.config)
    wa.configure(paths, server, operator_key=str(key_file), grant_group="web")
    wa.configure(paths, allow_reboot=True)
    config = wa.load_config(paths)
    assert config["operator_keys"] == [keys[0][1]] and config["grant_group"] == "web"
    key_file.write_text(json.dumps({"operator_keys": []}))
    with pytest.raises(wa.AgentError, match="operator key file"):
        wa.configure(paths, operator_key=str(key_file))


@pytest.mark.parametrize(
    "extra",
    [
        {"operator_keys": "abc", "grant_group": "web"},
        {"operator_keys": None},
        {"operator_keys": ["00"], "grant_group": "web"},
        {"operator_keys": ["f" * 768]},
        {"operator_keys": ["f" * 768], "grant_group": " web"},
        {"grant_group": "web"},
        {"operator_keys": [], "grant_group": "web"},
    ],
)
def test_invalid_settings_stop_the_agent(tmp_path, extra, capsys):
    paths = wa.Paths(str(tmp_path))
    os.makedirs(os.path.dirname(paths.config))
    Path(paths.config).write_text(json.dumps({"server_url": "https://tower.example.com", **extra}))
    assert wa.main(["run"], paths) == 1
    assert "operator" in capsys.readouterr().err


def test_command_line_options():
    arguments = ["configure", "--operator-key", "k.json", "--grant-group", "web"]
    parsed = wa.build_parser().parse_args(arguments)
    assert (parsed.operator_key, parsed.grant_group) == ("k.json", "web")


# ---------------------------------------------------------------- enforcement


@pytest.fixture
def pinned(tmp_path, keys):
    rig = Rig(tmp_path)
    rig.config.update(operator_keys=[keys[0][1]], grant_group="web")
    rig.wall = ISSUED + 3600
    return rig


def run(rig, document, task_type="apply_patches", parameters=None, task_id=1):
    if parameters is None and task_type == "apply_patches":
        parameters = {"scope": "security", "restart_services": True, "reboot": "if_required"}
    rig.client.tasks = [{**task(task_type, parameters, task_id), "grant": document}]
    before = len(rig.client.results())
    rig.run()
    results = rig.client.results()
    return results[before] if len(results) > before else None


def stale_service(rig):
    rig.process(100, "nginx.service")


def ran(rig, command):
    return any(command in " ".join(argv) for argv in rig.system.calls)


@pytest.mark.parametrize("task_type", ["apply_patches", "restart_services", "reboot"])
def test_no_grant_no_change(pinned, task_type):
    stale_service(pinned)
    result = run(pinned, None, task_type)
    assert result["status"] == "failed"
    assert result["error"] == "no valid operator grant: the tower sent none"
    assert not ran(pinned, "--no-remove") and not ran(pinned, "try-restart")
    assert not ran(pinned, "reboot") and not ran(pinned, "dpkg --force")
    assert pinned.client.checkins()[0]["facts"]["grant_group"] == "web"


def test_refresh_inventory_needs_no_grant(pinned):
    assert run(pinned, None, "refresh_inventory")["status"] == "succeeded"


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"groups": ["db"]}, "not for group web"),
        ({"issued_at": ISSUED - 86400, "expires_at": ISSUED}, "expired"),
        ({"issued_at": ISSUED + 10 * 86400, "expires_at": ISSUED + 20 * 86400}, "future"),
        ({"rules": []}, "no open rule permits apply_patches"),
    ],
)
def test_refused_grants(pinned, signed, changes, reason):
    result = run(pinned, signed(**changes))
    assert result["status"] == "failed" and reason in result["error"]
    assert not ran(pinned, "--no-remove")


def test_newer_grant_retires_older_ones(pinned, signed):
    # Even a revocation that has already expired by the time the host sees it.
    revoke = signed(issued_at=ISSUED + 100, expires_at=ISSUED + 200, rules=[])
    assert "expired" in run(pinned, revoke)["error"]
    assert pinned.state()["grant_issued_at"] == ISSUED + 100
    assert "newer grant" in run(pinned, signed(), task_id=2)["error"]
    assert "newer grant" in run(pinned, signed(), "reboot", task_id=3)["error"]


def test_enrolling_again_keeps_the_newest_grant(pinned, signed):
    run(pinned, signed())
    pinned.agent().enroll("token")
    assert pinned.state()["grant_issued_at"] == ISSUED


def test_invalid_stored_issue_time_is_corrupt_state():
    with pytest.raises(ValueError):
        wa.parse_state(json.dumps({"grant_issued_at": "0"}))
    assert wa.parse_state("{}")["grant_issued_at"] == 0


def test_patching_outside_the_window_does_not_reboot(pinned, signed):
    stale_service(pinned)
    pinned.write("/run/reboot-required", "")
    result = run(pinned, signed())
    assert result["status"] == "succeeded", result
    assert result["result"]["restarted_units"] == ["nginx.service"]
    assert result["result"]["reboot_skipped"] == (
        "no valid operator grant: no open rule permits reboot"
    )
    assert not ran(pinned, "systemctl reboot")


def test_window_closing_during_the_upgrade_stops_restart_and_reboot(pinned, signed):
    stale_service(pinned)
    pinned.write("/run/reboot-required", "")
    rules = [RULES[1]]
    pinned.wall = SATURDAY + 7140

    class Slow(FakeSystem):
        def __call__(self, argv, timeout, env=None):
            if "--no-remove" in argv:
                pinned.wall += 120
            return super().__call__(argv, timeout, env)

    pinned.system.__class__ = Slow
    everything = {"scope": "all", "restart_services": True, "reboot": "if_required"}
    result = run(pinned, signed(rules=rules), parameters=everything)
    assert result["status"] == "succeeded", result
    assert "restart_services" in result["result"]["restart_skipped"]
    assert "reboot" in result["result"]["reboot_skipped"]
    assert ran(pinned, "--no-remove")
    assert not ran(pinned, "try-restart") and not ran(pinned, "systemctl reboot")


def test_reboot_inside_the_window(pinned, signed):
    pinned.wall = SATURDAY
    assert run(pinned, signed(), "reboot") is None
    assert pinned.state()["running"]["phase"] == "rebooting"


def test_restart_not_permitted(pinned, signed):
    stale_service(pinned)
    rules = [{"actions": ["apply_patches"], "scope": "all", "windows": None}]
    result = run(pinned, signed(rules=rules))
    assert result["status"] == "succeeded", result
    assert "restart_services" in result["result"]["restart_skipped"]
    result = run(pinned, signed(rules=rules), "restart_services", task_id=2)
    assert result["status"] == "failed" and "restart_services" in result["error"]
    assert not ran(pinned, "try-restart")


def test_unpinned_host_ignores_grants(tmp_path):
    rig = Rig(tmp_path)
    result = run(rig, {"payload": "junk"})
    assert result["status"] == "succeeded", result
    assert "grant_group" not in rig.client.checkins()[0]["facts"]
