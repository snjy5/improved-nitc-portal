#!/usr/bin/env python3
"""LAN device dashboard."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def parse_gateway_map(text: str) -> list[tuple]:
    """Parse 'cidr=gateway-base,cidr=gateway-base' into [(network, base), ...]."""
    rules = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        cidr, sep, base = item.partition("=")
        if not sep:
            raise ValueError(f"Bad PORTAL_GATEWAY_MAP entry: {item!r}")
        rules.append((ipaddress.ip_network(cidr.strip(), strict=False), base.strip().rstrip("/")))
    return rules


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("TRACKER_DB", BASE_DIR / "sessions.db"))
HOST = os.environ.get("TRACKER_HOST", "0.0.0.0")
PORT = int(os.environ.get("TRACKER_PORT", "8080"))
GATEWAY = os.getenv("PORTAL_BASE", "http://192.168.40.1:1000").rstrip("/")
PORTAL_CHECK_URL = os.getenv("PORTAL_CHECK_URL", "http://detectportal.firefox.com/canonical.html")
LOGOUT_URL = os.getenv("PORTAL_DEVICE_LOGOUT_URL", "")
# Hosts the portal login form may live on. Credentials are never posted anywhere else.
ALLOWED_PORTAL_HOSTS = {urllib.parse.urlparse(GATEWAY).hostname} | {
    host.strip() for host in os.getenv("PORTAL_ALLOWED_HOSTS", "").split(",") if host.strip()}
GATEWAY_MAP = parse_gateway_map(os.getenv("PORTAL_GATEWAY_MAP", ""))
# Keep the tracker host's own portal session after verifying a password (default: release it).
KEEP_SERVER_SESSION = os.getenv("PORTAL_KEEP_SERVER_SESSION", "") == "1"
SSL_CTX = ssl._create_unverified_context()  # Campus gateways use self-signed certificates.
TTL = 8 * 3600
REVERIFY = int(os.getenv("TRACKER_REVERIFY_SECONDS", str(7 * 86400)))
PURGE_AFTER = 3 * 86400
PORTAL_LOCK = threading.Lock()  # The tracker host has a single gateway session; serialize logins.


class PortalError(RuntimeError):
    """The portal could not be used (unreachable, unexpected page, unexpected host)."""


class PortalAuthError(PortalError):
    """The portal rejected the credentials."""


class Throttle:
    """Sliding-window limiter for failed sign-ins."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def _prune(self, key, now):
        hits = self.hits[key]
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        if not hits:
            del self.hits[key]
        return self.hits.get(key)

    def wait(self, key, now) -> int:
        """Seconds until another attempt is allowed (0 if allowed now)."""
        with self.lock:
            hits = self._prune(key, now)
            if hits and len(hits) >= self.limit:
                return int(hits[0] + self.window - now) + 1
            return 0

    def fail(self, key, now):
        with self.lock:
            self._prune(key, now)
            self.hits[key].append(now)

    def reset(self):
        with self.lock:
            self.hits.clear()


IP_THROTTLE = Throttle(limit=8, window=300)
USER_THROTTLE = Throttle(limit=10, window=600)


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as db:
        DB_PATH.chmod(0o600)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS lan_users(
              name TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL, verified REAL);
            CREATE TABLE IF NOT EXISTS lan_devices(
              id TEXT PRIMARY KEY, owner TEXT NOT NULL, auth TEXT UNIQUE,
              label TEXT, agent TEXT, ip TEXT, created REAL, seen REAL,
              requested REAL, delivered REAL, ended REAL);
            CREATE INDEX IF NOT EXISTS lan_owner ON lan_devices(owner);
        """)
        if "verified" not in {row[1] for row in db.execute("PRAGMA table_info(lan_users)")}:
            db.execute("ALTER TABLE lan_users ADD COLUMN verified REAL")  # Migrate older databases.
            db.commit()


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=67108864)


def gateway_for(ip: str | None) -> str:
    """Gateway base URL for a device: PORTAL_GATEWAY_MAP first, then a.b.c.1:1000, then PORTAL_BASE."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return GATEWAY
    if addr.version != 4 or addr.is_loopback:
        return GATEWAY
    for network, base in GATEWAY_MAP:
        if addr in network:
            return base
    prefix = ".".join(str(addr).split(".")[:3])
    return f"http://{prefix}.1:1000"


def portal_fetch(url: str, data: dict[str, str] | None = None, timeout: int = 5) -> tuple[str, int, str]:
    encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=encoded)
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        return resp.geturl(), resp.status, resp.read().decode("utf-8", errors="replace")


def check_portal_url(url: str) -> None:
    """Refuse to send credentials to a host that is not the portal."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme not in ("http", "https") or parts.hostname not in ALLOWED_PORTAL_HOSTS:
        raise PortalError(
            f"Portal redirected to an unexpected host ({parts.hostname!r}). "
            "If this is the real portal, add it to PORTAL_ALLOWED_HOSTS.")


def release_server_session(key: str) -> None:
    """Best effort: end the tracker host's own gateway session created while verifying a password."""
    for query in (key, "logout"):
        try:
            portal_fetch(f"{GATEWAY}/logout?{query}", timeout=4)
            return
        except (urllib.error.URLError, TimeoutError, OSError):
            continue


def _portal_login(username: str, password: str) -> str:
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
        raise PortalError("No 'magic' token found on portal page (already logged in or unreachable).")
    check_portal_url(login_url)
    resp_url, _, resp_html = portal_fetch(
        login_url,
        data={"username": username, "password": password, "magic": match.group(1)},
    )
    key_match = re.search(r"(?:keepalive|logout)\?([0-9a-fA-F]+)", resp_url) or re.search(
        r"(?:keepalive|logout)\?([0-9a-fA-F]+)", resp_html
    )
    if not key_match:
        if re.search(r"invalid|incorrect|failed|error|denied|wrong", resp_html, re.I):
            raise PortalAuthError("Invalid username or password.")
        snippet = re.sub(r"\s+", " ", resp_html)[:200]
        raise PortalAuthError(f"Portal login failed (url={resp_url}, body={snippet})")
    return key_match.group(1)


def portal_login(username: str, password: str) -> str:
    """Verify credentials with the portal, then release the session this created on the tracker host."""
    with PORTAL_LOCK:
        key = _portal_login(username, password)
        if not KEEP_SERVER_SESSION:
            release_server_session(key)
        return key


def verified_locally(db, name: str, password: str, now: float) -> bool:
    """True if the password matches the stored verifier and was confirmed by the portal recently."""
    row = db.execute("SELECT salt, verifier, verified FROM lan_users WHERE name=?", (name,)).fetchone()
    if not row or row[2] is None or now - row[2] > REVERIFY:
        return False
    return hmac.compare_digest(derive(password, row[0]), row[1])


def purge(db, now: float) -> None:
    db.execute("DELETE FROM lan_devices WHERE created<?", (now - PURGE_AFTER,))


def signin(db, data, ip, agent):
    name, password, label = data.get("username"), data.get("password"), data.get("label")
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        return 400, {"error": "Enter your username."}
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        return 400, {"error": "Enter your password."}
    if label is not None and (not isinstance(label, str) or len(label) > 40):
        return 400, {"error": "Label must be at most 40 characters."}
    name = name.strip().lower()
    now = time.time()
    wait = max(IP_THROTTLE.wait(ip, now), USER_THROTTLE.wait(name, now))
    if wait:
        return 429, {"error": f"Too many failed sign-ins. Try again in {wait} seconds.", "retry": wait}
    portal_verified = False
    if not verified_locally(db, name, password, now):
        try:
            portal_login(name, password)
            portal_verified = True
        except urllib.error.HTTPError as exc:
            IP_THROTTLE.fail(ip, now)
            USER_THROTTLE.fail(name, now)
            return 401, {"error": f"Portal rejected credentials (HTTP {exc.code})."}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 502, {"error": f"Portal unreachable: {exc}"}
        except PortalAuthError as exc:
            IP_THROTTLE.fail(ip, now)
            USER_THROTTLE.fail(name, now)
            return 401, {"error": str(exc)}
        except PortalError as exc:
            return 502, {"error": str(exc)}
    with db:
        # Serialize first sign-ins so two clients cannot claim the same name.
        db.execute("BEGIN IMMEDIATE")
        if portal_verified:
            salt = secrets.token_bytes(16)
            db.execute(
                """INSERT INTO lan_users VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE
                   SET salt=excluded.salt, verifier=excluded.verifier, verified=excluded.verified""",
                (name, salt, derive(password, salt), now),
            )
        bearer = secrets.token_urlsafe(32)
        db.execute("""INSERT INTO lan_devices(id,owner,auth,label,agent,ip,created,seen)
                      VALUES(?,?,?,?,?,?,?,?)""",
                   (secrets.token_hex(16), name, digest(bearer), (label or "").strip() or None,
                    agent, ip, now, now))
        purge(db, now)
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
            # Accepting the request ends this device's tracker session: the token stops working.
            count = db.execute("""UPDATE lan_devices SET delivered=?, ended=?, auth=NULL WHERE id=?
                AND requested=? AND delivered IS NULL""",(now,now,me["id"],data.get("request"))).rowcount
            return 200, {"accepted":bool(count), "url":LOGOUT_URL or gateway_for(ip) + "/logout?logout"}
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
