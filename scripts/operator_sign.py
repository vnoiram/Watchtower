#!/usr/bin/env python3
"""Create the operator key and sign host grants and agent releases. Run offline, never on the tower.

Needs the openssl command line tool, which asks for the passphrase itself.
"""

from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

# The verification rules are the agent's own, so nothing is signed that a host would refuse.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import watchtower_agent as agent  # noqa: E402

KEY_BITS = 3072


def openssl(*args):
    result = subprocess.run(["openssl", *args], stdout=subprocess.PIPE)
    if result.returncode != 0:
        raise agent.AgentError("openssl %s failed" % args[0])
    return result.stdout.decode()


def modulus_of(private):
    output = openssl("rsa", "-in", private, "-noout", "-modulus")
    return output.strip().partition("=")[2].lower()


def read_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise agent.AgentError("cannot read %s: %s" % (path, exc)) from None


def reserve(path, mode):
    """Create an empty file, refusing to touch an existing one."""
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode))
    except FileExistsError:
        raise agent.AgentError(path + " already exists") from None


def keygen(args):
    created = []
    try:
        reserve(args.private, 0o600)
        created.append(args.private)
        reserve(args.public, 0o644)
        created.append(args.public)
        openssl(
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:%d" % KEY_BITS,
            "-aes-256-cbc",
            "-out",
            args.private,
        )
        print("Enter the passphrase once more to write the public key.", file=sys.stderr)
        keys = agent.parse_operator_keys([modulus_of(args.private)])
        with open(args.public, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"operator_keys": keys}) + "\n")
    except BaseException:
        for path in created:
            with contextlib.suppress(OSError):
                os.unlink(path)
        raise


def sign(private, payload):
    with tempfile.TemporaryDirectory() as directory:
        source, target = os.path.join(directory, "payload"), os.path.join(directory, "signature")
        with open(source, "wb") as handle:
            handle.write(payload)
        openssl("dgst", "-sha256", "-sign", private, "-out", target, source)
        with open(target, "rb") as handle:
            signature = handle.read()
    return {
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(signature).decode(),
    }


def grant(args):
    now = int(time.time())
    payload = {
        "type": agent.GRANT_TYPE,
        "groups": args.group,
        "issued_at": now,
        "expires_at": now + args.days * 86400,
        "rules": read_json(args.rules),
    }
    document = sign(args.private, json.dumps(payload, separators=(",", ":")).encode())
    print("Enter the passphrase once more to check the result.", file=sys.stderr)
    agent.open_grant(document, agent.parse_operator_keys([modulus_of(args.private)]))
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document) + "\n")
    print("wrote %s, valid until %s" % (args.out, when(payload["expires_at"])))


def agent_version(source):
    """The AGENT_VERSION a file declares, read without running it."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise agent.AgentError("the agent file does not parse: %s" % exc) from None
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(getattr(target, "id", None) == "AGENT_VERSION" for target in node.targets)
            and isinstance(node.value, ast.Constant)
            and agent.release_version(node.value.value)
        ):
            return node.value.value
    raise agent.AgentError('the agent file has no AGENT_VERSION = "x.y.z"')


def release(args):
    with open(args.agent, "rb") as handle:
        content = handle.read()
    if len(content) > agent.MAX_RELEASE:
        raise agent.AgentError("the agent file is larger than %d bytes" % agent.MAX_RELEASE)
    payload = {
        "type": agent.RELEASE_TYPE,
        "version": agent_version(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "issued_at": int(time.time()),
    }
    document = sign(args.private, json.dumps(payload, separators=(",", ":")).encode())
    print("Enter the passphrase once more to check the result.", file=sys.stderr)
    agent.open_release(document, agent.parse_operator_keys([modulus_of(args.private)]))
    document["content"] = base64.b64encode(content).decode()
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document) + "\n")
    print("wrote %s, agent %s" % (args.out, payload["version"]))


def when(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def show(args):
    keys = agent.read_operator_key(args.public)
    document = read_json(args.file)
    content = document.pop("content", None) if isinstance(document, dict) else None
    data = agent.open_signed(document, keys, "document")
    if isinstance(data, dict) and data.get("type") == agent.RELEASE_TYPE:
        payload = agent.open_release(document, keys)
        if content is not None:
            try:
                raw = base64.b64decode(content, validate=True)
            except (TypeError, ValueError):
                raise agent.AgentError("the agent file is not valid base64") from None
            agent.check_content(raw, payload)
    else:
        payload = agent.open_grant(document, keys)
    print(json.dumps(payload, indent=2))
    print("signature: valid")
    print("issued:  " + when(payload["issued_at"]))
    if "expires_at" in payload:
        expired = " (EXPIRED)" if payload["expires_at"] <= time.time() else ""
        print("expires: " + when(payload["expires_at"]) + expired)


def build_parser():
    parser = argparse.ArgumentParser(prog="operator_sign.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("keygen", help="create a passphrase protected key pair")
    command.add_argument("--private", required=True, help="keep this offline")
    command.add_argument("--public", required=True, help="pinned on the hosts")
    command.set_defaults(run=keygen)
    command = commands.add_parser("grant", help="sign what hosts may do")
    command.add_argument("--private", required=True)
    command.add_argument("--rules", required=True, help="JSON list of rules; [] permits nothing")
    command.add_argument("--group", required=True, action="append", help="may be repeated")
    command.add_argument("--days", required=True, type=int, help="validity, 1 to 400")
    command.add_argument("--out", required=True)
    command.set_defaults(run=grant)
    command = commands.add_parser("release", help="sign an agent file for self-updates")
    command.add_argument("--private", required=True)
    command.add_argument("--agent", required=True, help="the watchtower_agent.py to release")
    command.add_argument("--out", required=True)
    command.set_defaults(run=release)
    command = commands.add_parser("show", help="verify a signed document and print it")
    command.add_argument("--public", required=True)
    command.add_argument("file")
    command.set_defaults(run=show)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (agent.AgentError, OSError) as exc:
        print("operator_sign.py: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
