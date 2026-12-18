#!/usr/bin/env python3
"""Background companion for the portal tracker. No browser tab needed.

Runs on the device you want to be able to log out remotely. It registers itself as a
device (label "agent: <hostname>"), heartbeats, and when a logout is requested from the
dashboard it calls the gateway's logout URL from this device's own IP.

Usage:
    python3 portal_agent.py --server http://portal.local --username you
    PORTAL_PASSWORD=... python3 portal_agent.py --server https://portal.example.edu --username you

The password is read from PORTAL_PASSWORD or prompted. It is never written to disk; only the
session token is saved (mode 0600). The token expires after 8 hours: set PORTAL_PASSWORD to let
the agent sign in again unattended, otherwise it exits and asks you to restart it.
"""
import argparse
import getpass
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "portal-agent/1.0"
UNVERIFIED = ssl._create_unverified_context()  # Campus gateways and LAN certs are often self-signed.


class AuthExpired(Exception):
    pass


def api(server: str, path: str, body: dict, token: str = "", timeout: int = 10) -> dict:
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(f"{server}/api/{path}", json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=UNVERIFIED) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            message = json.load(exc).get("error", "")
        except ValueError:
            message = ""
        if exc.code == 401 and token:
            raise AuthExpired(message) from exc
        raise RuntimeError(message or f"Tracker returned HTTP {exc.code}") from exc


def save_token(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(token)


def sign_in(server: str, username: str, token_file: Path) -> str:
    password = os.environ.get("PORTAL_PASSWORD") or getpass.getpass(f"Portal password for {username}: ")
    result = api(server, "signin", {"username": username, "password": password,
                                    "label": f"agent: {socket.gethostname()}"[:40]}, timeout=40)
    save_token(token_file, result["token"])
    return result["token"]


def run_logout(url: str) -> bool:
    """Call the gateway logout URL from this device. Any HTTP response counts as reached."""
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=5, context=UNVERIFIED):
                return True
        except urllib.error.HTTPError:
            return True
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(1 + attempt)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", required=True, help="Tracker base URL, e.g. http://portal.local")
    parser.add_argument("--username", help="Portal username (prompted if omitted)")
    parser.add_argument("--interval", type=int, default=15, help="Seconds between heartbeats (default 15)")
    parser.add_argument("--token-file", type=Path, default=Path.home() / ".portal-agent-token")
    args = parser.parse_args()
    server = args.server.rstrip("/")
    interval = max(5, args.interval)  # Server marks devices Offline after 30s; stay well inside that.
    username = args.username or input("Portal username: ").strip()

    token = args.token_file.read_text().strip() if args.token_file.exists() else ""
    failures = 0
    while True:
        try:
            if not token:
                token = sign_in(server, username, args.token_file)
            state = api(server, "pulse", {}, token)
            failures = 0
            me = next(d for d in state["devices"] if d["id"] == state["current"])
            if me["requested"] and not me["delivered"]:
                ack = api(server, "ack", {"request": me["requested"]}, token)
                if ack["accepted"]:
                    reached = run_logout(ack["url"])
                    args.token_file.unlink(missing_ok=True)
                    print("Remote logout requested; gateway " + ("reached." if reached else "NOT reached."))
                    return 0 if reached else 1
        except AuthExpired:
            token = ""
            args.token_file.unlink(missing_ok=True)
            if not os.environ.get("PORTAL_PASSWORD"):
                print("Session expired. Restart the agent (or set PORTAL_PASSWORD for unattended runs).")
                return 2
            continue
        except (RuntimeError, urllib.error.URLError, TimeoutError, OSError) as exc:
            failures += 1
            print(f"Tracker error ({failures}): {exc}", file=sys.stderr)
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
