from contextlib import closing
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from tracker import server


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


class TrackerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(server, "DB_PATH", Path(tmp.name)/"test.db"))
        server.init_db()

    def login(self, name, password="test-local"):
        return request("/api/signin", {"username":name, "password":password})

    def test_first_login(self):
        self.assertEqual(request("/")[1].count(b"<input"),2)
        self.assertEqual(self.login("alice","")[0],400)
        self.assertEqual(self.login("alice")[0],200)
        self.assertEqual(self.login("Alice","wrong")[0],401)
        self.assertEqual(self.login("ALICE")[0],200)
        with closing(sqlite3.connect(server.DB_PATH)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM lan_users").fetchone()[0],1)
        self.assertNotIn(b"test-local",server.DB_PATH.read_bytes())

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
        row = next(d for d in pulse(a)["devices"] if d["id"] == target["id"])
        ack = {"request":row["requested"]}
        self.assertTrue(request("/api/ack",ack,a)[1]["accepted"])
        self.assertFalse(request("/api/ack",ack,a)[1]["accepted"])
        request("/api/signout",{},a)
        self.assertEqual(request("/api/pulse",{},a)[0],401)
        self.assertEqual(request("/api/pulse",{},b)[0],200)
