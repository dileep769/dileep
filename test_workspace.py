"""Integration suite using isolated accounts and live loopback TLS."""

import os, tempfile, hashlib, unittest, secrets, sqlite3
from pathlib import Path
from unittest.mock import patch
from werkzeug.security import generate_password_hash


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        with patch.dict(os.environ, QS_HOME=cls.temp.name):
            import app
        cls.module = app
        cls.app = app.app
        cls.password = secrets.token_urlsafe(16)
        cls.creds = generate_password_hash(cls.password)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        m = self.module
        swap = patch.object(
            m, "DB", Path(self.temp.name) / (secrets.token_hex(4) + ".db")
        )
        swap.start()
        self.addCleanup(swap.stop)
        self.addCleanup(lambda: m.run(m.hub.clean(True)))
        m.init()
        self.clients = {}
        self.tokens = {}
        with sqlite3.connect(m.DB) as db:
            for name in ("amy", "ben", "eve"):
                db.execute("INSERT INTO users VALUES (?,?)", (name, self.creds))
        for name in ("amy", "ben"):
            self.signin(name)
        self.room = self.req("amy", "connect").json["room"]

    def signin(self, name):
        c = self.clients[name] = self.app.test_client()
        r = c.post(
            "/api/auth/login",
            json=dict(username=name, password=self.password),
            headers={"X-QuantumShield": "1"},
            base_url="https://localhost",
        )
        self.assertEqual(r.status_code, 200)
        self.tokens[name] = r.json["csrf"]

    def req(self, user, op, data=None, peer=None, headers=None):
        target = peer or ("amy" if user != "amy" else "ben")
        h = {
            "X-CSRF": self.tokens[user],
            "X-QuantumShield": "1",
            "X-Room": getattr(self, "room", ""),
        }
        args = {}
        if op == "upload":
            h.update(
                {
                    "X-File-Name": "../a.bin",
                    "X-SHA256": hashlib.sha256(data).hexdigest(),
                }
            )
            args.update(data=data, content_type="application/octet-stream")
        elif data is not None:
            args["json"] = data
        h.update(headers or {})
        url = op if op.startswith("/") else "/api/room/" + target + "/" + op
        return self.clients[user].open(
            url,
            method="GET" if op in ("state", "/api/audit", "/api/me") else "POST",
            base_url="https://localhost",
            headers=h,
            **args
        )

    def test_registration_password_hash_and_duplicate(self):
        c = self.app.test_client()
        opts = dict(
            base_url="https://localhost",
            json=dict(username="newaccount", password=self.password),
            headers={"X-QuantumShield": "1"},
        )
        r = c.post("/api/auth/register", **opts)
        self.assertEqual(r.status_code, 200)
        for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, r.headers["Set-Cookie"])
        self.assertEqual(c.post("/api/auth/register", **opts).status_code, 409)
        with sqlite3.connect(self.module.DB) as db:
            self.assertTrue(
                db.execute("SELECT digest FROM users WHERE name='newaccount'")
                .fetchone()[0]
                .startswith("scrypt:")
            )

    def test_authentication_and_origin(self):
        self.assertEqual(
            self.app.test_client()
            .get("/api/me", base_url="https://localhost")
            .status_code,
            401,
        )
        self.assertEqual(
            self.req("amy", "close", headers={"X-CSRF": "wrong"}).status_code, 403
        )
        self.assertEqual(
            self.req(
                "ben", "close", headers={"Origin": "https://else.invalid"}
            ).status_code,
            403,
        )

    def test_idle_timeout(self):
        with sqlite3.connect(self.module.DB) as db:
            db.execute("UPDATE sessions SET seen=0 WHERE user='amy'")
        self.assertEqual(self.req("amy", "state").status_code, 401)

    def test_logout_revokes_token(self):
        cookie = self.clients["amy"].get_cookie(self.module.COOKIE).value
        self.req("amy", "/api/logout")
        self.clients["amy"].set_cookie(self.module.COOKIE, cookie)
        self.assertEqual(self.req("amy", "state").status_code, 401)

    def test_rate_limit(self):
        for i in range(6):
            r = self.req(
                "amy",
                "/api/auth/login",
                dict(username="eve", password="incorrect_lab_password"),
            )
            self.assertEqual(r.status_code, 401 if i < 5 else 429)

    def test_bidirectional_and_sender_binding(self):
        for user in ("amy", "ben"):
            r = self.req(user, "message", dict(text="Bonjour !", role="eve"))
            self.assertEqual(r.json["history"][-1]["author"], user)
        self.assertEqual(len(self.req("amy", "state").json["history"]), 2)
        self.assertNotIn(
            "Bonjour", self.req("amy", "/api/audit").get_data(as_text=True)
        )

    def test_file_both_directions_and_limits(self):
        for user, peer in [("amy", "ben"), ("ben", "amy")]:
            data = os.urandom(self.module.LIMIT)
            f = self.req(user, "upload", data).json["file"]
            self.assertEqual(f["name"], "a.bin")
            self.assertEqual(self.req(peer, "download", {"id": f["id"]}).data, data)
        self.assertEqual(self.req("amy", "upload", b"").status_code, 400)
        self.assertEqual(
            self.req("amy", "upload", bytes(self.module.LIMIT + 1)).status_code, 413
        )

    def test_recipient_only_and_conversation_isolation(self):
        self.signin("eve")
        key = self.req("amy", "upload", b"sample").json["file"]["id"]
        self.assertEqual(self.req("amy", "download", dict(id=key)).status_code, 404)
        other = self.req("eve", "connect").json
        self.assertNotEqual(other["room"], self.room)
        self.assertEqual(other["files"], [])
        self.assertEqual(
            self.req(
                "eve", "download", dict(id=key), headers={"X-Room": other["room"]}
            ).status_code,
            404,
        )
        self.assertEqual(self.req("eve", "download", dict(id=key)).status_code, 409)
        self.assertNotIn(
            "File sent", self.req("eve", "/api/audit").get_data(as_text=True)
        )

    def test_signature_data_and_metadata_tampering(self):
        key = self.req("amy", "upload", b"abc").json["file"]["id"]
        files = self.module.hub.rooms[("amy", "ben")].chat.files
        meta, sig, data = files[key]
        for changed in [
            (meta, sig, b"abd"),
            (meta, sig[::-1], data),
            (dict(meta, name="fake.bin"), sig, data),
        ]:
            files[key] = changed
            self.assertEqual(self.req("ben", "download", dict(id=key)).status_code, 422)

    def test_browser_digest_required(self):
        self.assertEqual(
            self.req(
                "ben", "upload", b"hello", headers={"X-SHA256": "0" * 64}
            ).status_code,
            422,
        )
        self.assertEqual(self.req("amy", "state").json["files"], [])

    def test_cleanup_and_stale_request(self):
        self.req("amy", "upload", b"sample")
        self.req("ben", "close")
        self.assertIsNone(self.req("amy", "state").json["room"])
        self.assertEqual(self.req("amy", "connect").json["files"], [])
        self.assertEqual(self.req("amy", "message", dict(text="old")).status_code, 409)

    def test_room_timeout(self):
        self.module.hub.rooms[("amy", "ben")].touched -= 1900
        self.assertIsNone(self.req("amy", "state").json["room"])

    def test_benchmark_isolated(self):
        result = self.req("amy", "/api/benchmark").json
        self.assertEqual(len(result["rows"]), 10)
        self.assertEqual(set(result["medians"]), {"X25519MLKEM768", "X25519"})
        self.assertEqual(
            self.req("amy", "state").json["handshake"]["Negotiated TLS1.3 group"],
            "X25519MLKEM768",
        )
