from contextlib import closing
import io
import json
import sqlite3
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch
import server

ORIGINAL_PORTAL_LOGIN = server.portal_login


def request(path, payload=None, token=""):
    body = json.dumps(payload).encode() if payload is not None else b""
    method = "POST" if body else "GET"
    headers = (f"{method} {path} HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n"
               f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
    stream = Mock()
    stream.makefile.return_value = io.BytesIO(headers.encode() + body)
    output = io.BytesIO()
    stream.sendall.side_effect = output.write
    server.TrackerHandler(stream, ("127.0.0.1", 1234), None)
    head, content = output.getvalue().split(b"\r\n\r\n", 1)
    return int(head.split()[1]), json.loads(content) if b"application/json" in head else content


def fake_portal(name, password):
    if password != "test-local":
        raise server.PortalAuthError("Invalid username or password.")
    return "0abc12ef"


class TrackerTests(unittest.TestCase):
    def start(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.start(patch.object(server, "DB_PATH", Path(self.tmp.name)/"test.db"))
        self.portal = Mock(side_effect=fake_portal)
        self.start(patch.object(server, "portal_login", self.portal))
        server.IP_THROTTLE.reset()
        server.USER_THROTTLE.reset()
        server.init_db()

    def login(self, name, password="test-local", **extra):
        return request("/api/signin", {"username":name, "password":password, **extra})

    def devices(self, token):
        return request("/api/pulse", {}, token)[1]["devices"]

    def test_first_login(self):
        self.assertEqual(request("/")[1].count(b"<input"),3)
        self.assertEqual(self.login("alice","")[0],400)
        self.assertEqual(self.login("alice")[0],200)
        self.assertEqual(self.login("Alice","wrong")[0],401)
        self.assertEqual(self.login("ALICE")[0],200)
        with closing(sqlite3.connect(server.DB_PATH)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM lan_users").fetchone()[0],1)
        self.assertNotIn(b"test-local",server.DB_PATH.read_bytes())

    def test_repeat_signin_skips_portal_until_reverify(self):
        self.assertEqual(self.login("alice")[0],200)
        self.assertEqual(self.login("alice")[0],200)
        self.assertEqual(self.portal.call_count,1)
        # A wrong password is always checked with the portal, never trusted locally.
        self.assertEqual(self.login("alice","wrong")[0],401)
        self.assertEqual(self.portal.call_count,2)
        with patch.object(server,"REVERIFY",-1):
            self.assertEqual(self.login("alice")[0],200)
        self.assertEqual(self.portal.call_count,3)

    def test_failed_signins_are_throttled(self):
        for _ in range(8):
            self.assertEqual(self.login("alice","wrong")[0],401)
        status, body = self.login("alice")
        self.assertEqual(status,429)
        self.assertIn("retry",body)
        self.assertEqual(self.portal.call_count,8)

    def test_portal_outages_are_not_counted_as_failures(self):
        self.portal.side_effect = server.PortalError("portal down")
        for _ in range(12):
            self.assertEqual(self.login("alice")[0],502)
        self.portal.side_effect = fake_portal
        self.assertEqual(self.login("alice")[0],200)

    def test_http_error_from_portal_is_a_failure(self):
        self.portal.side_effect = urllib.error.HTTPError("http://x", 403, "no", {}, None)
        self.assertEqual(self.login("alice")[0],401)

    def test_expiry(self):
        token = self.login("alice")[1]["token"]
        with patch.object(server,"TTL",0):
            self.assertEqual(request("/api/pulse",{},token)[0],401)

    def test_registry(self):
        a = self.login("alice")[1]["token"]
        b = self.login("alice")[1]["token"]
        c = self.login("bob")[1]["token"]
        def pulse(token):
            return request("/api/pulse",{},token)[1]
        state = pulse(a)
        self.assertEqual(len(state["devices"]),2)
        self.assertEqual(state["devices"][0]["ip"],"127.0.0.1")
        self.assertEqual(len(pulse(c)["devices"]),1)
        target = {"id":state["current"]}
        self.assertEqual(request("/api/request",target,c)[0],404)
        self.assertEqual(request("/api/request",target,b)[0],200)
        self.assertEqual(request("/api/request",target,b)[0],404)  # already queued
        row = next(d for d in pulse(a)["devices"] if d["id"] == target["id"])
        ack = {"request":row["requested"]}
        status, result = request("/api/ack",ack,a)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["url"], server.GATEWAY + "/logout?logout")
        # Accepting a logout ends the device's tracker session.
        self.assertEqual(request("/api/ack",ack,a)[0],401)
        self.assertEqual(request("/api/pulse",{},a)[0],401)
        self.assertEqual(request("/api/pulse",{},b)[0],200)
        row = next(d for d in pulse(b)["devices"] if d["id"] == target["id"])
        self.assertIsNotNone(row["delivered"])
        self.assertIsNotNone(row["ended"])

    def test_signout(self):
        a = self.login("alice")[1]["token"]
        request("/api/signout",{},a)
        self.assertEqual(request("/api/pulse",{},a)[0],401)

    def test_label_and_purge(self):
        self.login("alice")
        with closing(sqlite3.connect(server.DB_PATH)) as db:
            db.execute("UPDATE lan_devices SET created=?", (time.time() - server.PURGE_AFTER - 10,))
            db.commit()
        status, result = self.login("alice", label="agent: laptop")
        self.assertEqual(status,200)
        devices = self.devices(result["token"])
        self.assertEqual([d["label"] for d in devices],["agent: laptop"])  # old row purged
        self.assertEqual(self.login("alice", label=5)[0],400)
        self.assertEqual(self.login("alice", label="x"*41)[0],400)

    def test_gateway_for(self):
        self.assertEqual(server.gateway_for("10.4.7.23"),"http://10.4.7.1:1000")
        self.assertEqual(server.gateway_for("127.0.0.1"),server.GATEWAY)
        self.assertEqual(server.gateway_for("garbage"),server.GATEWAY)
        self.assertEqual(server.gateway_for("::1"),server.GATEWAY)
        rules = server.parse_gateway_map("10.4.0.0/16=http://10.4.0.254:1000/")
        with patch.object(server,"GATEWAY_MAP",rules):
            self.assertEqual(server.gateway_for("10.4.7.23"),"http://10.4.0.254:1000")
            self.assertEqual(server.gateway_for("10.5.7.23"),"http://10.5.7.1:1000")
        with self.assertRaises(ValueError):
            server.parse_gateway_map("nonsense")

    def test_migrates_old_schema(self):
        path = Path(self.tmp.name)/"old.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE lan_users(name TEXT PRIMARY KEY, salt BLOB NOT NULL, verifier BLOB NOT NULL)")
            db.commit()
        with patch.object(server,"DB_PATH",path):
            server.init_db()
        with closing(sqlite3.connect(path)) as db:
            self.assertIn("verified",[row[1] for row in db.execute("PRAGMA table_info(lan_users)")])


class PortalFlowTests(unittest.TestCase):
    """Exercise the real portal_login against a scripted portal."""

    def scripted(self, login_url, keep=False):
        calls = []
        def fetch(url, data=None, timeout=5):
            calls.append((url, data))
            if "detectportal" in url:
                return login_url, 200, '<input name="magic" value="m1">'
            if data is not None:
                return "http://192.168.40.1:1003/keepalive?0abc12ef", 200, ""
            return url, 200, ""
        return calls, fetch

    def test_credentials_only_go_to_the_portal(self):
        calls, fetch = self.scripted("http://evil.example/login")
        with patch.object(server,"portal_fetch",fetch):
            with self.assertRaises(server.PortalError):
                ORIGINAL_PORTAL_LOGIN("alice","secret")
        self.assertTrue(all(data is None for _, data in calls))

    def test_extra_hosts_can_be_allowed(self):
        calls, fetch = self.scripted("https://login.campus.example/fgtauth?1")
        with patch.object(server,"portal_fetch",fetch), \
             patch.object(server,"ALLOWED_PORTAL_HOSTS",{"login.campus.example"}):
            self.assertEqual(ORIGINAL_PORTAL_LOGIN("alice","secret"),"0abc12ef")

    def test_server_session_is_released_after_verifying(self):
        calls, fetch = self.scripted("http://192.168.40.1:1003/fgtauth?1")
        with patch.object(server,"portal_fetch",fetch):
            self.assertEqual(ORIGINAL_PORTAL_LOGIN("alice","secret"),"0abc12ef")
        self.assertEqual(calls[-1][0], server.GATEWAY + "/logout?0abc12ef")

    def test_server_session_can_be_kept(self):
        calls, fetch = self.scripted("http://192.168.40.1:1003/fgtauth?1")
        with patch.object(server,"portal_fetch",fetch), patch.object(server,"KEEP_SERVER_SESSION",True):
            ORIGINAL_PORTAL_LOGIN("alice","secret")
        self.assertFalse(any("/logout" in url for url, _ in calls))


if __name__ == "__main__":
    unittest.main()
