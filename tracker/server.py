#!/usr/bin/env python3
"""LAN device dashboard."""
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("TRACKER_DB", BASE_DIR / "sessions.db"))
HOST = os.environ.get("TRACKER_HOST", "0.0.0.0")
PORT = int(os.environ.get("TRACKER_PORT", "8080"))
GATEWAY = os.getenv("PORTAL_BASE", "http://192.168.40.1:1000").rstrip("/")
PORTAL_CHECK_URL = os.getenv("PORTAL_CHECK_URL", "http://detectportal.firefox.com/canonical.html")
LOGOUT_URL = os.getenv("PORTAL_DEVICE_LOGOUT_URL", "")
SSL_CTX = ssl._create_unverified_context()
TTL = 8 * 3600


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as db:
        DB_PATH.chmod(0o600)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS lan_users(
              name TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS lan_devices(
              id TEXT PRIMARY KEY, owner TEXT NOT NULL, auth TEXT UNIQUE,
              label TEXT, agent TEXT, ip TEXT, created REAL, seen REAL,
              requested REAL, delivered REAL, ended REAL);
            CREATE INDEX IF NOT EXISTS lan_owner ON lan_devices(owner);
        """)


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def portal_fetch(url: str, data: dict[str, str] | None = None, timeout: int = 5) -> tuple[str, int, str]:
    encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=encoded)
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        return resp.geturl(), resp.status, resp.read().decode("utf-8", errors="replace")


def portal_login(username: str, password: str) -> str:
    """Authenticate against the captive portal and return the keepalive key."""
    login_url, _, html = portal_fetch(PORTAL_CHECK_URL)
    match = re.search(r'name="magic"[^>]*value="([^"]+)"', html)
    if not match:
        # Clear any existing native/stale session on the gateway, then retry once.
        try:
            portal_fetch(f"{GATEWAY}/logout?logout")
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        login_url, _, html = portal_fetch(PORTAL_CHECK_URL)
        match = re.search(r'name="magic"[^>]*value="([^"]+)"', html)
    if not match:
        raise RuntimeError("No 'magic' token found on portal page (already logged in or unreachable).")
    resp_url, _, resp_html = portal_fetch(
        login_url,
        data={"username": username, "password": password, "magic": match.group(1)},
    )
    key_match = re.search(r"(?:keepalive|logout)\?([0-9a-fA-F]+)", resp_url) or re.search(
        r"(?:keepalive|logout)\?([0-9a-fA-F]+)", resp_html
    )
    if not key_match:
        if re.search(r"invalid|incorrect|failed|error|denied|wrong", resp_html, re.I):
            raise RuntimeError("Invalid username or password.")
        snippet = re.sub(r"\s+", " ", resp_html)[:200]
        raise RuntimeError(f"Portal login failed (url={resp_url}, body={snippet})")
    return key_match.group(1)


def signin(db, data, ip, agent):
    name, password = data.get("username"), data.get("password")
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        return 400, {"error": "Enter your username."}
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        return 400, {"error": "Enter your password."}
    name = name.strip().lower()
    try:
        portal_login(name, password)
    except urllib.error.HTTPError as exc:
        return 401, {"error": f"Portal rejected credentials (HTTP {exc.code})."}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 502, {"error": f"Portal unreachable: {exc}"}
    except RuntimeError as exc:
        return 401, {"error": str(exc)}
    with db:
        # Serialize first sign-ins so two clients cannot claim the same name.
        db.execute("BEGIN IMMEDIATE")
        salt = secrets.token_bytes(16)
        verifier = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=67108864)
        db.execute(
            "INSERT INTO lan_users VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET salt=excluded.salt, verifier=excluded.verifier",
            (name, salt, verifier),
        )
        bearer = secrets.token_urlsafe(32)
        now = time.time()
        db.execute("""INSERT INTO lan_devices(id,owner,auth,agent,ip,created,seen)
                      VALUES(?,?,?,?,?,?,?)""",
                   (secrets.token_hex(16), name, digest(bearer), agent, ip, now, now))
    return 200, {"token": bearer}


def lan(db, path, token, data, ip, agent):
    db.row_factory = sqlite3.Row
    now = time.time()
    with db:
        db.execute("BEGIN IMMEDIATE")
        me = db.execute("SELECT * FROM lan_devices WHERE auth=?", (digest(token),)).fetchone()
        if not me or now >= me["created"] + TTL:
            return 401, {"error":"Sign in to the LAN tracker again."}
        if path == "signout":
            db.execute("UPDATE lan_devices SET ended=?,auth=NULL WHERE id=?", (now,me["id"]))
            return 200, {}
        if path == "request":
            count = db.execute("""UPDATE lan_devices SET requested=?, delivered=NULL WHERE id=? AND owner=?
                AND auth IS NOT NULL AND (requested IS NULL OR delivered IS NOT NULL) AND created>?""",
                (now,str(data.get("id")),me["owner"],now-TTL)).rowcount
            if not count:
                return 404, {"error":"Device unavailable or already queued."}
            return 200, {}
        if path == "ack":
            count = db.execute("""UPDATE lan_devices SET delivered=? WHERE id=?
                AND requested=? AND delivered IS NULL""",(now,me["id"],data.get("request"))).rowcount
            m = re.match(r"^(\d+\.\d+\.\d+)\.\d+$", ip or "")
            gw = f"http://{m.group(1)}.1:1000" if m and not ip.startswith("127.") else GATEWAY
            return 200, {"accepted":bool(count), "url":LOGOUT_URL or gw + "/logout?logout"}
        if path != "pulse":
            return 404, {}
        db.execute("UPDATE lan_devices SET seen=?,ip=?,agent=? WHERE id=?", (now,ip,agent,me["id"]))
        rows = db.execute("""SELECT id,label,agent,ip,created,seen,requested,delivered,ended
                             FROM lan_devices WHERE owner=? ORDER BY created DESC""",(me["owner"],))
        return 200, {"name":me["owner"],"current":me["id"],"now":now,"ttl":TTL,
                     "devices":[dict(row) for row in rows]}


class TrackerHandler(BaseHTTPRequestHandler):
    def reply(self, status, data, mime="application/json"):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; form-action 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path in ("/", "/index.html"):
            return self.reply(200, (BASE_DIR / "index.html").read_bytes(), "text/html")
        if path == "/app.js":
            return self.reply(200, (BASE_DIR / "app.js").read_bytes(), "text/javascript")
        self.reply(404, {})

    def do_POST(self):
        if self.path not in {"/api/signin", "/api/pulse", "/api/request", "/api/ack", "/api/signout"}:
            return self.reply(404, {})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048 or self.headers.get_content_type() != "application/json":
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self.reply(400, {"error": "Invalid request"})
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        try:
            with closing(sqlite3.connect(DB_PATH)) as db:
                ip = self.client_address[0]
                agent = self.headers.get("User-Agent", "")[:300]
                if self.path == "/api/signin":
                    status, result = signin(db, data, ip, agent)
                else:
                    status, result = lan(db, self.path[5:], token, data, ip, agent)
        except (ValueError, sqlite3.Error):
            return self.reply(503, {"error": "Tracker unavailable. Please retry."})
        self.reply(status, result)

    def log_message(self, *args):
        pass


def get_local_ips() -> list[str]:
    """Return local IPv4 addresses across all interfaces."""
    ips = {"127.0.0.1"}
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True, timeout=2)
        for match in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out):
            ips.add(match.group(1))
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.168.40.1", 80))
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(ips)


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), TrackerHandler)
    cert, key = os.getenv("TRACKER_TLS_CERT"), os.getenv("TRACKER_TLS_KEY")
    scheme = "http"
    if cert or key:
        if not cert or not key:
            raise ValueError("Set both TRACKER_TLS_CERT and TRACKER_TLS_KEY")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    else:
        print("HTTP only. Configure TLS before using tracker accounts on a shared LAN.")
    print(f"Session tracker listening on {scheme}://{HOST}:{PORT}")
    if HOST == "0.0.0.0":
        for ip in get_local_ips():
            print(f"  -> {scheme}://{ip}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
