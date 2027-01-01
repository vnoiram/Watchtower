"""Self-updates of the Linux agent: signed releases, the trial run and the swap.

Signing needs the openssl command line tool; the keys are generated for each test run.
"""

import base64
import hashlib
import json
import os
import shutil
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent import watchtower_agent as wa
from scripts import operator_sign
from tests.test_agent import CREDENTIAL, FakeSystem, Rig, ok, task
from tests.test_agent_grants import keys, on_terminal, payload  # noqa: F401

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is not available")

SOURCE = Path(wa.__file__).read_bytes()
CURRENT = wa.AGENT_VERSION
NEWER = "9.0.0"
# Runs an agent file against a test root instead of "/".
WRAPPER = """import runpy, sys
program, root, command = sys.argv[1:4]
agent = runpy.run_path(program)
sys.exit(agent["main"]([command], agent["Paths"](root)))
"""


def with_version(version, source=SOURCE):
    line = b'AGENT_VERSION = "%s"' % CURRENT.encode()
    assert source.count(line) == 1
    return source.replace(line, b'AGENT_VERSION = "%s"' % version.encode())


NEW_SOURCE = with_version(NEWER)


def release_payload(content=NEW_SOURCE, **changes):
    return {
        "type": "watchtower-agent-release",
        "version": NEWER,
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "issued_at": 1_767_225_600,
        **changes,
    }


@pytest.fixture(scope="module")
def release(keys):  # noqa: F811
    cache = {}

    def sign(content=NEW_SOURCE, **changes):
        raw = json.dumps(release_payload(content, **changes)).encode()
        if raw not in cache:
            cache[raw] = operator_sign.sign(keys[0][0], raw)
        return cache[raw]

    return sign


class UpdateRig(Rig):
    """A host that opted in, with the agent installed as a file of its own."""

    def __init__(self, root, key):
        super().__init__(root)
        self.program = Path(self.paths("/opt/watchtower-agent/watchtower_agent.py"))
        self.program.parent.mkdir(parents=True)
        self.program.write_bytes(SOURCE)
        self.content = NEW_SOURCE
        self.download = None
        self.config.update(operator_keys=[key], grant_group="web")
        self.config["allow_actions"] = [*self.config["allow_actions"], "update_agent"]
        self.system.overrides[" trial"] = ok(NEWER + "\n")
        post = self.client.post

        def serve(path, body, credential=None):
            status, data = post(path, body, credential)
            if path != "/v1/agent/release":
                return status, data
            assert credential == CREDENTIAL
            if self.download:
                return self.download
            return status, {"content": base64.b64encode(self.content).decode()}

        self.client.post = serve

    def agent(self):
        agent = super().agent()
        agent.program = str(self.program)
        return agent

    def update(self, document, task_id=1):
        self.client.tasks = [{**task("update_agent", task_id=task_id), "release": document}]
        self.run()
        results = self.client.results()
        return results[-1] if results else None

    def leftovers(self):
        return sorted(path.name for path in self.program.parent.iterdir())

    def assert_untouched(self):
        assert self.program.read_bytes() == SOURCE
        assert self.leftovers() == ["watchtower_agent.py"]


@pytest.fixture
def rig(tmp_path, keys):  # noqa: F811
    return UpdateRig(tmp_path, keys[0][1])


# ---------------------------------------------------------------- documents


def test_release_and_grant_are_not_interchangeable(keys, release):  # noqa: F811
    trusted = [keys[0][1]]
    assert wa.open_release(release(), trusted) == release_payload()
    grant = operator_sign.sign(keys[0][0], json.dumps(payload()).encode())
    with pytest.raises(wa.AgentError, match="not a release"):
        wa.open_release(grant, trusted)
    with pytest.raises(wa.AgentError, match="not a grant"):
        wa.open_grant(release(), trusted)
    with pytest.raises(wa.AgentError, match="signature"):
        wa.open_release(release(), [keys[1][1]])
    altered = {**release(), "payload": release(version="9.0.1")["payload"]}
    with pytest.raises(wa.AgentError, match="signature"):
        wa.open_release(altered, trusted)
    with pytest.raises(wa.AgentError, match="sent none"):
        wa.open_release(None, trusted)


@pytest.mark.parametrize(
    "changes",
    [
        {"version": "9.0"},
        {"version": "09.0.0"},
        {"version": "9.0.10000"},
        {"version": "9.0.0\n"},
        {"version": 9},
        {"sha256": "A" * 64},
        {"sha256": "a" * 63},
        {"size": 0},
        {"size": wa.MAX_RELEASE + 1},
        {"size": True},
        {"issued_at": 1.5},
        {"extra": 1},
    ],
)
def test_invalid_release_values(keys, release, changes):  # noqa: F811
    with pytest.raises(wa.AgentError, match="release"):
        wa.open_release(release(**changes), [keys[0][1]])


# ---------------------------------------------------------------- the task


def test_update_swaps_the_file_and_reports_from_the_new_version(rig, release, monkeypatch):
    rig.program.chmod(0o600)
    assert rig.update(release()) is None
    assert rig.program.read_bytes() == NEW_SOURCE
    assert rig.program.stat().st_mode & 0o777 == 0o644
    previous = Path(str(rig.program) + ".previous")
    assert previous.read_bytes() == SOURCE
    assert rig.leftovers() == ["watchtower_agent.py", "watchtower_agent.py.previous"]
    assert rig.state()["running"]["phase"] == "updating"
    assert "interrupted_upgrade" not in rig.state() or not rig.state()["interrupted_upgrade"]
    [trial] = rig.system.ran(" trial")
    assert trial[1:] == ["-I", str(rig.program.parent / ".watchtower_agent.new"), "trial"]

    monkeypatch.setattr(wa, "AGENT_VERSION", NEWER)
    rig.run()
    [result] = rig.client.results()
    assert result["status"] == "succeeded"
    assert result["result"] == {"from_version": CURRENT, "to_version": NEWER}
    assert rig.state()["running"] is None


def test_old_version_running_after_the_swap_is_a_failure(rig, release):
    rig.update(release())
    rig.run()
    [result] = rig.client.results()
    assert (result["status"], result["error"]) == ("failed", "the new version did not take effect")


@pytest.mark.parametrize("version", [CURRENT, "0.0.1"])
def test_same_or_older_version_is_refused(rig, release, version):
    result = rig.update(release(with_version(version), version=version))
    assert result["status"] == "failed" and "not newer" in result["error"]
    assert not rig.system.ran(" trial")
    assert not [path for path, _ in rig.client.requests if path.endswith("/release")]
    rig.assert_untouched()


def test_versions_compare_numerically(rig, release, monkeypatch):
    monkeypatch.setattr(wa, "AGENT_VERSION", "0.9.0")
    rig.content = with_version("0.10.0")
    rig.system.overrides[" trial"] = ok("0.10.0\n")
    assert rig.update(release(rig.content, version="0.10.0")) is None
    assert rig.program.read_bytes() == rig.content


def test_no_grant_is_needed(rig, release):
    assert "grant" not in task("update_agent")
    assert rig.update(release()) is None


@pytest.mark.parametrize("missing", ["opt in", "key"])
def test_refused_without_opt_in_or_key(rig, release, missing):
    if missing == "key":
        del rig.config["operator_keys"], rig.config["grant_group"]
    else:
        rig.config["allow_actions"].remove("update_agent")
    assert "self_update" not in rig.agent().facts()
    result = rig.update(release())
    assert (result["status"], result["error"]) == (
        "failed",
        "update_agent is not allowed by local config",
    )
    rig.assert_untouched()


def test_opted_in_hosts_say_so(rig):
    assert rig.agent().facts()["self_update"] is True


@pytest.mark.parametrize(
    "content,error",
    [
        (NEW_SOURCE + b"#", "signed size and hash"),
        (NEW_SOURCE[:-1] + b"#", "signed size and hash"),
        (b"", "signed size and hash"),
    ],
)
def test_altered_content(rig, release, content, error):
    rig.content = content
    result = rig.update(release())
    assert result["status"] == "failed" and error in result["error"]
    assert not rig.system.ran(" trial")
    rig.assert_untouched()


@pytest.mark.parametrize(
    "answer,error",
    [
        ((404, {}), "HTTP 404"),
        ((200, []), "HTTP 200"),
        ((200, {}), "not valid base64"),
        ((200, {"content": "!!!"}), "not valid base64"),
    ],
)
def test_bad_download(rig, release, answer, error):
    rig.download = answer
    result = rig.update(release())
    assert result["status"] == "failed" and error in result["error"]
    rig.assert_untouched()


def test_unsigned_release_is_refused(rig, release):
    result = rig.update({**release(), "signature": base64.b64encode(b"x" * 384).decode()})
    assert "signature" in result["error"]
    rig.assert_untouched()


@pytest.mark.parametrize(
    "outcome",
    [
        ok("Traceback " + CREDENTIAL, code=1),
        wa.CmdResult(0, NEWER + "\n", "", True),
        ok("9.9.9\n"),
        ok(""),
    ],
    ids=["fails", "hangs", "other version", "silent"],
)
def test_failed_trial(rig, release, outcome):
    rig.system.overrides[" trial"] = outcome
    result = rig.update(release())
    assert result["status"] == "failed" and "failed its trial" in result["error"]
    assert CREDENTIAL not in json.dumps(rig.client.requests)
    assert CREDENTIAL not in json.dumps(rig.state())
    rig.assert_untouched()


def test_symlinked_agent_file_is_left_alone(rig, release):
    real = rig.program.parent / "real.py"
    rig.program.rename(real)
    rig.program.symlink_to(real)
    result = rig.update(release())
    assert result["status"] == "failed" and "symbolic link" in result["error"]
    assert rig.program.is_symlink() and real.read_bytes() == SOURCE
    assert rig.leftovers() == ["real.py", "watchtower_agent.py"]


def test_failed_rename_is_reported(rig, release, monkeypatch):
    replace = os.replace

    def refuse(source, target):
        if target == str(rig.program):
            raise PermissionError(13, "Permission denied")
        replace(source, target)

    monkeypatch.setattr(os, "replace", refuse)
    result = rig.update(release())
    assert result["status"] == "failed" and "Permission denied" in result["error"]
    assert rig.program.read_bytes() == SOURCE
    assert ".watchtower_agent.new" not in rig.leftovers()


def test_a_failing_directory_flush_after_the_rename(rig, release, monkeypatch):
    fsync = os.fsync

    def fail(fd):
        if rig.program.read_bytes() == NEW_SOURCE and stat.S_ISDIR(os.fstat(fd).st_mode):
            monkeypatch.setattr(os, "fsync", fsync)
            raise OSError(5, "Input/output error")
        fsync(fd)

    monkeypatch.setattr(os, "fsync", fail)
    assert rig.update(release()) is None
    assert os.fsync is fsync, "the failure was not reached"
    assert rig.state()["running"]["phase"] == "updating"


class PowerCut(BaseException):
    pass


@pytest.mark.parametrize("renamed", [False, True])
def test_crash_around_the_rename(rig, release, monkeypatch, renamed):
    replace = os.replace

    def crash(source, target):
        if target != str(rig.program):
            return replace(source, target)
        if renamed:
            replace(source, target)
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", crash)
        with pytest.raises(PowerCut):
            rig.update(release())
    if renamed:
        monkeypatch.setattr(wa, "AGENT_VERSION", NEWER)
    else:
        # A real power cut would not have run the cleanup either.
        (rig.program.parent / ".watchtower_agent.new").write_bytes(b"x")
    rig.run()
    [result] = rig.client.results()
    assert result["status"] == ("succeeded" if renamed else "failed")
    assert rig.program.read_bytes() == (NEW_SOURCE if renamed else SOURCE)
    assert ".watchtower_agent.new" not in rig.leftovers()


# ---------------------------------------------------------------- trial


class Tower(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, self.headers["Authorization"], json.loads(body)))
        data = json.dumps(self.server.answer).encode()
        self.send_response(self.server.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def tower():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Tower)
    server.seen, server.status = [], 200
    server.answer = {"task": task("reboot"), "inventory_requested": True}
    server.url = "http://127.0.0.1:%d" % server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def write_config(rig):
    wa.ensure_dir(os.path.dirname(rig.paths.config))
    wa.atomic_write(rig.paths.config, json.dumps(rig.config))


@pytest.fixture
def real(rig, tower, tmp_path):
    """The rig, with trials run by the downloaded file in a process of its own."""
    rig.config["server_url"] = tower.url
    write_config(rig)
    wrapper = tmp_path / "wrapper.py"
    wrapper.write_text(WRAPPER)
    fake = rig.system

    def run(argv, timeout, env=None):
        if argv[-1] != "trial":
            return fake(argv, timeout, env)
        command = [sys.executable, "-I", str(wrapper), argv[2], str(rig.root), "trial"]
        return wa.run_command(command, timeout)

    rig.system = run
    return rig


def snapshot(directory):
    return {
        str(path): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in sorted(Path(directory).rglob("*"))
        if path.is_file()
    }


def test_real_trial(real, tower, release, monkeypatch):
    state = wa.fresh_state()
    state["grant_issued_at"] = 5
    wa.atomic_write(real.paths.state, json.dumps(state))
    during = []
    swap = wa.Agent.swap

    def observe(agent, new, version):
        during.append(real.state())
        swap(agent, new, version)

    monkeypatch.setattr(wa.Agent, "swap", observe)
    assert real.update(release()) is None
    assert real.program.read_bytes() == NEW_SOURCE
    [(path, authorization, body)] = tower.seen
    assert path == "/v1/agent/checkin" and authorization == "Bearer " + CREDENTIAL
    assert list(body) == ["facts"]
    assert body["facts"]["agent_version"] == NEWER and body["facts"]["self_update"] is True
    # The trial ran no task and left the state as the caller had saved it.
    assert during[0]["running"]["phase"] == "executing" and during[0]["grant_issued_at"] == 5


@pytest.mark.parametrize(
    "content",
    [
        b"import time\ntime.sleep(600)\n" + NEW_SOURCE,
        b"def broken(:\n" + NEW_SOURCE,
        with_version("9.9.9"),
        b'import sys\nsys.exit("no such module")\n' + NEW_SOURCE,
    ],
    ids=["hangs", "syntax error", "other version", "exits"],
)
def test_real_trial_of_a_broken_file(real, release, monkeypatch, content):
    monkeypatch.setattr(wa, "TRIAL_TIMEOUT", 3)
    real.content = content
    result = real.update(release(content))
    assert result["status"] == "failed" and "failed its trial" in result["error"]
    real.assert_untouched()


def test_real_trial_with_a_tower_that_rejects_the_checkin(real, tower, release):
    tower.status = 500
    result = real.update(release())
    assert result["status"] == "failed" and "HTTP 500" in result["error"]
    assert CREDENTIAL not in json.dumps(real.client.requests)
    real.assert_untouched()


def test_trial_writes_nothing(rig, tower, capsys, monkeypatch):
    rig.config["server_url"] = tower.url
    write_config(rig)
    monkeypatch.setattr(wa, "run_command", FakeSystem())
    before = snapshot(rig.root)
    assert wa.main(["trial"], rig.paths) == 0
    assert capsys.readouterr().out == CURRENT + "\n"
    assert snapshot(rig.root) == before
    assert not os.path.exists(rig.paths.lock)

    with wa.exclusive_lock(rig.paths):
        assert wa.main(["trial"], rig.paths) == 0

    tower.answer = []
    assert wa.main(["trial"], rig.paths) == 1
    wa.atomic_write(rig.paths.state, "{broken")
    before = snapshot(rig.root)
    assert wa.main(["trial"], rig.paths) == 1
    assert snapshot(rig.root) == before
    os.unlink(rig.paths.credential)
    assert wa.main(["trial"], rig.paths) == 1
    captured = capsys.readouterr()
    assert CREDENTIAL not in captured.out + captured.err


# ---------------------------------------------------------------- configure and signing


def test_configure_opts_in_only_with_a_key(tmp_path, keys):  # noqa: F811
    paths = wa.Paths(str(tmp_path))
    url = "https://tower.example.com"
    with pytest.raises(wa.AgentError, match="--operator-key"):
        wa.configure(paths, url, allow_self_update=True)
    assert not os.path.exists(paths.config)
    public = tmp_path / "operator.json"
    public.write_text(json.dumps({"operator_keys": [keys[0][1]]}))
    wa.configure(paths, url, operator_key=str(public), grant_group="web")
    assert "update_agent" not in wa.load_config(paths)["allow_actions"]
    wa.configure(paths, allow_self_update=True)
    wa.configure(paths, allow_self_update=True)
    assert wa.load_config(paths)["allow_actions"].count("update_agent") == 1


def test_signing_tool_release_and_show(tmp_path, keys, capsys):  # noqa: F811
    source = tmp_path / "agent.py"
    source.write_bytes(NEW_SOURCE)
    out = tmp_path / "release.json"
    arguments = ["release", "--private", keys[0][0], "--agent", str(source), "--out", str(out)]
    assert operator_sign.main(arguments) == 0
    document = json.loads(out.read_text())
    assert sorted(document) == ["content", "payload", "signature"]
    assert base64.b64decode(document.pop("content")) == NEW_SOURCE
    signed = wa.open_release(document, [keys[0][1]])
    assert signed["version"] == NEWER and signed["size"] == len(NEW_SOURCE)

    public = tmp_path / "operator.json"
    public.write_text(json.dumps({"operator_keys": [keys[0][1]]}))
    capsys.readouterr()
    assert operator_sign.main(["show", "--public", str(public), str(out)]) == 0
    assert NEWER in capsys.readouterr().out
    altered = {**json.loads(out.read_text()), "content": base64.b64encode(b"x").decode()}
    out.write_text(json.dumps(altered))
    assert operator_sign.main(["show", "--public", str(public), str(out)]) == 1


@pytest.mark.parametrize(
    "source",
    [
        b"def broken(:",
        b"x = 1\n",
        b'AGENT_VERSION = "1.0"\n',
        b"AGENT_VERSION = f()\n",
        NEW_SOURCE + b"#" * wa.MAX_RELEASE,
    ],
    ids=["syntax", "none", "short", "call", "too large"],
)
def test_signing_tool_refuses_a_file(tmp_path, keys, source):  # noqa: F811
    path = tmp_path / "agent.py"
    path.write_bytes(source)
    out = tmp_path / "release.json"
    arguments = ["release", "--private", keys[0][0], "--agent", str(path), "--out", str(out)]
    assert operator_sign.main(arguments) == 1
    assert not out.exists()
