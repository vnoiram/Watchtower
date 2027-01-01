"""Runs the Pester tests of the Windows agent, including its contract with the real API.

Skipped without PowerShell and Pester 5, unless WATCHTOWER_REQUIRE_PESTER is set, which turns that
into a failure. WATCHTOWER_PESTER_VERSION picks one installed version of Pester. WATCHTOWER_PWSH may
name another way to start PowerShell: "powershell" for Windows PowerShell 5.1, or for example
"docker exec <container> pwsh" for a container that sees the repository under the same path and
shares the host network.
"""

import json
import os
import shlex
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from api.app.config import Settings, get_settings
from api.app.database import Base, get_db
from api.app.main import app

TESTS = Path(__file__).resolve().parent / "windows"
PWSH = shlex.split(os.environ.get("WATCHTOWER_PWSH", "")) or [
    path for path in [shutil.which("pwsh")] if path
]
ADMIN_TOKEN = "contract-admin-secret"
PESTER_VERSION = os.environ.get("WATCHTOWER_PESTER_VERSION", "")


def run_pwsh(command, timeout=600):
    return subprocess.run(
        [*PWSH, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        # Windows PowerShell writes in the console code page.
        errors="replace",
        timeout=timeout,
    )


@pytest.fixture(scope="module", autouse=True)
def require_pester():
    unavailable = pytest.fail if os.environ.get("WATCHTOWER_REQUIRE_PESTER") else pytest.skip
    if not PWSH:
        unavailable("pwsh is not available")
    wanted = (
        f"$_.Version -eq '{PESTER_VERSION}'" if PESTER_VERSION else "$_.Version -ge [version]'5.0'"
    )
    probe = f"if (-not (Get-Module -ListAvailable Pester | ? {{ {wanted} }})) {{ exit 3 }}"
    if run_pwsh(probe).returncode != 0:
        unavailable("Pester 5 is not available")


def run_pester(path, variables=None):
    assignments = "".join(f"$env:{key} = '{value}'; " for key, value in (variables or {}).items())
    if PESTER_VERSION:
        assignments += f"Import-Module Pester -RequiredVersion '{PESTER_VERSION}' -EA Stop; "
    result = run_pwsh(
        f"{assignments}$c = New-PesterConfiguration; $c.Run.Path = '{path}'; "
        "$c.Run.Exit = $true; $c.Output.Verbosity = 'Normal'; Invoke-Pester -Configuration $c"
    )
    assert result.returncode == 0, result.stdout[-8000:] + result.stderr[-4000:]
    return result.stdout


def test_pester_suite():
    run_pester(TESTS)


class Proxy(BaseHTTPRequestHandler):
    """Forwards to the tower, and misbehaves on request."""

    def log_message(self, *args):
        pass

    def reply(self, status, body, headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200, json.dumps({"followed": self.server.followed}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path.startswith("/_fault/"):
            self.server.faults.add(self.path.rsplit("/", 1)[1])
            return self.reply(200, b"{}")
        if self.path.startswith("/redirect/"):
            return self.reply(307, b"", {"Location": "/followed"})
        if self.path == "/followed":
            self.server.followed += 1
            return self.reply(200, b"{}")
        if self.path.startswith("/huge/"):
            try:
                return self.reply(200, b'"' + b"x" * (2 * 1024 * 1024) + b'"')
            except OSError:
                return None  # the agent hangs up once it has seen too much
        headers = {"Content-Type": "application/json"}
        if self.headers.get("Authorization"):
            headers["Authorization"] = self.headers["Authorization"]
        request = urllib.request.Request(self.server.tower + self.path, body, headers)
        try:
            with urllib.request.urlopen(request) as response:
                status, answer = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, answer = error.code, error.read()
        kind = (
            "drop-result" if self.path.endswith("/result") else "drop-" + self.path.split("/")[-1]
        )
        if kind in self.server.faults:
            # The tower has acted; the agent never hears about it.
            self.server.faults.discard(kind)
            self.close_connection = True
            return None
        return self.reply(status, answer, {"Content-Type": "application/json"})


@pytest.fixture
def tower(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'tower.db'}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    settings = Settings(
        _env_file=None,
        api_tokens=f"contract:{ADMIN_TOKEN}:admin",
        fleet_actions_enabled=True,
    )

    def database():
        with sessions() as session:
            yield session

    saved = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_settings] = lambda: settings
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "the tower did not start"
        time.sleep(0.05)
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    proxy.tower, proxy.faults, proxy.followed = url, set(), 0
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        yield url, f"http://127.0.0.1:{proxy.server_address[1]}"
    finally:
        proxy.shutdown()
        proxy.server_close()
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(saved)
        engine.dispose()


def test_agent_against_the_real_tower(tower):
    url, proxy = tower
    output = run_pester(
        TESTS / "Contract.Tests.ps1",
        {"WT_CONTRACT_URL": url, "WT_CONTRACT_PROXY": proxy, "WT_CONTRACT_ADMIN": ADMIN_TOKEN},
    )
    # A skipped contract file would also exit 0.
    assert "Skipped: 0" in output, output[-4000:]


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is not available")
def test_documents_of_the_signing_tool_are_accepted_by_both_agents(tmp_path):
    # The Linux agent, whose checks the signing tool uses, cannot be imported on Windows.
    pytest.importorskip("fcntl")
    from agent import watchtower_agent
    from scripts import operator_sign

    key, out = tmp_path / "operator.pem", tmp_path / "grant.json"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]
        + ["-out", str(key)],
        check=True,
        capture_output=True,
    )
    public = operator_sign.modulus_of(str(key))
    window = {"days": [0, 6], "start_minute": 1439, "duration_minutes": 1440}
    rules = [
        {"actions": ["apply_patches"], "scope": "security", "windows": None},
        {"actions": ["reboot"], "scope": "all", "windows": [window]},
    ]
    (tmp_path / "rules.json").write_text(json.dumps(rules))
    arguments = ["grant", "--private", str(key), "--rules", str(tmp_path / "rules.json")]
    # ASCII escapes in the payload must decode the same way on both sides.
    arguments += ["--group", "web", "--group", "b\u00fcro", "--days", "400", "--out", str(out)]
    assert operator_sign.main(arguments) == 0
    document = out.read_text().strip()
    expected = watchtower_agent.open_grant(json.loads(document), [public])
    module = TESTS.parents[1] / "agent/windows/WatchtowerAgent.psm1"
    result = run_pwsh(
        f"Import-Module '{module}' -DisableNameChecking; "
        f"$d = ConvertFrom-WtJson '{document}'; "
        f"ConvertTo-WtJson (Open-WtGrant -Document $d -Keys @('{public}'))"
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-4000:]
    assert json.loads(result.stdout) == expected
