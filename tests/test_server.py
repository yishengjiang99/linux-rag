import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from rag.index import write_db

DATA = tempfile.mkdtemp()
write_db(f"{DATA}/man.db", [("pipe(2) DESCRIPTION", "man2/pipe.2", "", "pipe2 creates a pipe with O_CLOEXEC flags")])
write_db(f"{DATA}/prod.db", [("nginx error log", "/var/log/nginx/error.log", "L1-1", "upstream prematurely closed 502 SECRETPRODLINE")])
os.environ.update(RAG_DATA=DATA, RAG_ADMIN_PASSWORD="correct-horse-battery", RAG_PER_IP_DAILY="3",
                  RAG_GLOBAL_DAILY="100", RAG_REQ_PER_MIN="1000", XAI_API_KEY="test")

from rag import grok, server  # noqa: E402

PROMPTS = []


def fake_chat(messages, model, max_tokens, timeout=60):
    PROMPTS.append(messages[1]["content"])
    return "answer <b>[1]</b>", {"total_tokens": 1}


grok.chat = fake_chat


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._live_search = server.live.search
        server.live.search = lambda q, **k: []
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        server.live.search = cls._live_search

    def req(self, method, path, body=None, cookie=None, ip="198.51.100.1", raw=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        h = {"X-Real-IP": ip}
        if body is not None or raw is not None:
            h["Content-Type"] = "application/json"
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, body=raw if raw is not None else (json.dumps(body) if body is not None else None), headers=h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        ck = sc.split(";")[0] if sc else cookie
        try:
            data = json.loads(data)
        except ValueError:
            pass
        return r.status, data, ck, r

    def test_page_under_prefix(self):
        st, body, _, r = self.req("GET", "/rag/")
        self.assertEqual(st, 200)
        self.assertIn(b"Linux RAG", body)
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        st, _, _, r = self.req("GET", "/rag")
        self.assertEqual((st, r.getheader("Location")), (301, "/rag/"))
        self.assertEqual(self.req("GET", "/rag/app.js")[0], 200)

    def test_lens_assets_and_offline_mode(self):
        with patch.object(server, "LENS_LIVE", False):
            for prefix in ("", "/rag"):
                status, page, _, headers = self.req("GET", prefix + "/lens")
                self.assertEqual(status, 200)
                self.assertIn(b'Kernel Lens', page)
                self.assertIn("script-src 'self'", headers.getheader("Content-Security-Policy"))
                self.assertEqual(self.req("GET", prefix + "/lens.js")[0], 200)
                self.assertEqual(self.req("GET", prefix + "/lens.css")[0], 200)
                self.assertEqual(self.req("GET", prefix + "/lens.json")[1]["frames"][0]["id"], 0)
                self.assertEqual(self.req("GET", prefix + "/api/lens")[0], 204)
                self.assertEqual(self.req("GET", prefix + "/lens/")[3].getheader("Location"), prefix + "/lens")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux streaming")
    def test_lens_stream_is_public_lab_only(self):
        from rag import lens

        feed = lens.Feed(capacity=1, interval=0.03)
        with patch.object(lens, "feed", feed), patch.object(server, "LENS_LIVE", True), \
                patch.object(server.live, "search") as live, patch.object(server.cmds, "sources_for") as cmds:
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            r = None
            try:
                c.request("GET", "/rag/api/lens?file=/etc/passwd&cmd=ignored")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
                self.assertEqual(r.getheader("X-Accel-Buffering"), "no")
                self.assertIsNone(r.getheader("Set-Cookie"))
                for _ in range(2):
                    line = r.readline()
                    self.assertTrue(line.startswith(b"data: "))
                    self.assertEqual(r.readline(), b"\n")
                    packet = json.loads(line[6:])
                    self.assertEqual(set(packet), {"page", "interval", "frame"})
                    self.assertEqual(set(packet["frame"]), {"mem", "sched", "tcp", "file", "pipe", "id", "t"})
                    self.assertNotIn(b"SECRETPRODLINE", line)
                self.assertEqual(self.req("GET", "/api/lens")[0], 503)
                live.assert_not_called()
                cmds.assert_not_called()
            finally:
                if r is not None:
                    r.close()
                c.close()
            with feed.condition:
                self.assertTrue(feed.condition.wait_for(lambda: feed.readers == 0, timeout=3))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux streaming")
    def test_lens_per_ip_cap_and_release(self):
        from rag import lens

        feed = lens.Feed(capacity=24, interval=0.03)
        conns = []
        with patch.object(lens, "feed", feed), patch.object(server, "LENS_LIVE", True), \
                patch.object(server, "LENS_PER_IP", 2):
            try:
                for _ in range(2):
                    c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
                    c.request("GET", "/rag/api/lens", headers={"X-Real-IP": "203.0.113.8"})
                    r = c.getresponse()
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.getheader("Cache-Control"), "no-cache")
                    self.assertEqual(r.getheader("X-Accel-Buffering"), "no")
                    conns.append((c, r))
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
                c.request("GET", "/rag/api/lens", headers={"X-Real-IP": "203.0.113.8"})
                r = c.getresponse()
                self.assertEqual(r.status, 429)
                c.close()
                other = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
                other.request("GET", "/rag/api/lens", headers={"X-Real-IP": "203.0.113.9"})
                ro = other.getresponse()
                self.assertEqual(ro.status, 200)
                conns.append((other, ro))
            finally:
                for c, r in conns:
                    r.close()
                    c.close()
            with feed.condition:
                self.assertTrue(feed.condition.wait_for(lambda: feed.readers == 0, timeout=3))
            self.assertEqual(server.lens_ips, {})

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux streaming")
    def test_lens_stream_ends_at_max_duration(self):
        from rag import lens

        feed = lens.Feed(capacity=2, interval=0.03)
        with patch.object(lens, "feed", feed), patch.object(server, "LENS_LIVE", True), \
                patch.object(server, "LENS_STREAM_SECONDS", 0.2):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                c.request("GET", "/rag/api/lens")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                body = r.read()
                self.assertIn(b"data: ", body)
            finally:
                c.close()
            with feed.condition:
                self.assertTrue(feed.condition.wait_for(lambda: feed.readers == 0, timeout=3))

    def test_ask_cites_and_caps(self):
        ip = "198.51.100.20"
        st, d, ck, _ = self.req("POST", "/rag/api/ask", {"q": "pipe with flags"}, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertEqual(d["sources"][0]["label"], "pipe(2) DESCRIPTION — man2/pipe.2")
        self.assertTrue(d["sources"][0]["url"].startswith("https://man7.org/"))
        self.assertNotIn("SECRETPRODLINE", PROMPTS[-1])
        self.req("POST", "/rag/api/ask", {"q": "pipe"}, ip=ip)
        self.req("POST", "/rag/api/ask", {"q": "pipe"}, ip=ip)
        st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "pipe"}, ip=ip)
        self.assertEqual(st, 429)
        self.assertIn("daily limit", d["error"])

    def test_admin_gate(self):
        ip = "198.51.100.30"
        st, d, ck, _ = self.req("POST", "/rag/api/login", {"password": "nope"}, ip=ip)
        self.assertEqual(st, 403)
        st, d, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.assertEqual(st, 200)
        st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "nginx 502 upstream"}, cookie=ck, ip=ip)
        self.assertIn("SECRETPRODLINE", PROMPTS[-1])
        self.assertEqual(d["sources"][0]["corpus"], "prod")
        # prod comes first, so a full context budget of public hits can't crowd it out
        self.assertLess(PROMPTS[-1].index("SECRETPRODLINE"), PROMPTS[-1].index("Question:"))
        self.req("POST", "/rag/api/logout", {}, cookie=ck, ip=ip)
        self.req("POST", "/rag/api/ask", {"q": "nginx 502 upstream"}, cookie=ck, ip=ip)
        self.assertNotIn("SECRETPRODLINE", PROMPTS[-1])

    def test_public_ask_gets_no_live_or_prod(self):
        calls = []
        hits = [{"title": "live nginx", "path": "/etc/nginx/nginx.conf", "loc": "L1-1",
                 "body": "LIVEUNIQUEMARKER listen 80", "score": -10.0, "read_at": 1_000.0}]

        def fake(q, **k):
            calls.append(q)
            return [dict(h) for h in hits]

        server.live.search = fake
        try:
            ip = "198.51.100.70"
            st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "nginx listen"}, ip=ip)
            self.assertEqual(st, 200, d)
            self.assertEqual(calls, [])
            self.assertNotIn("LIVEUNIQUEMARKER", PROMPTS[-1])
            self.assertFalse(any(s["corpus"] in ("live", "prod") for s in d["sources"]))
            st, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
            self.assertEqual(st, 200)
            st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "nginx listen"}, cookie=ck, ip=ip)
            self.assertEqual(st, 200, d)
            self.assertEqual(calls, ["nginx listen"])
            self.assertIn("LIVEUNIQUEMARKER", PROMPTS[-1])
            self.assertLess(PROMPTS[-1].index("LIVEUNIQUEMARKER"), PROMPTS[-1].index("Question:"))
            self.assertEqual(d["sources"][0]["corpus"], "live")
            self.assertIn("(live, read ", d["sources"][0]["label"])
            self.assertIn(" PT", d["sources"][0]["label"])
        finally:
            server.live.search = lambda q, **k: []

    def test_cmd_sources_admin_only(self):
        calls = []

        def fake(q, runner=None):
            calls.append(q)
            return [{"title": "cmd tls_expiry", "path": "openssl x509 -noout -enddate -subject -in /etc/letsencrypt/live/x/fullchain.pem",
                     "loc": "", "body": "CMDUNIQUEMARKER notAfter=Feb 14 17:03:39 2027 GMT", "score": 0,
                     "corpus": "cmd", "ran_at": 1_000.0}]

        orig = server.cmds.sources_for
        server.cmds.sources_for = fake
        try:
            ip = "198.51.100.80"
            st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "When do the TLS certs expire?"}, ip=ip)
            self.assertEqual(st, 200, d)
            self.assertEqual(calls, [])
            self.assertNotIn("CMDUNIQUEMARKER", PROMPTS[-1])
            self.assertFalse(any(s["corpus"] == "cmd" for s in d["sources"]))
            st, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
            self.assertEqual(st, 200)
            st, d, _, _ = self.req("POST", "/rag/api/ask", {"q": "When do the TLS certs expire?"}, cookie=ck, ip=ip)
            self.assertEqual(st, 200, d)
            self.assertEqual(calls, ["When do the TLS certs expire?"])
            self.assertIn("CMDUNIQUEMARKER", PROMPTS[-1])
            self.assertEqual(d["sources"][0]["corpus"], "cmd")
            self.assertIn("(cmd, ran ", d["sources"][0]["label"])
            self.assertIn("openssl x509 -noout -enddate", d["sources"][0]["label"])
            self.req("POST", "/rag/api/logout", {}, cookie=ck, ip=ip)
            calls.clear()
            self.req("POST", "/rag/api/ask", {"q": "When do the TLS certs expire?"}, cookie=ck, ip=ip)
            self.assertEqual(calls, [])
            self.assertNotIn("CMDUNIQUEMARKER", PROMPTS[-1])
        finally:
            server.cmds.sources_for = orig

    def test_login_rate_limited(self):

        codes = [self.req("POST", "/rag/api/login", {"password": "x"}, ip="198.51.100.40")[0] for _ in range(7)]
        self.assertEqual(codes[-1], 429)

    def test_uploads_private_and_limited(self):
        st, d, ck_a, _ = self.req("POST", "/rag/api/upload", {"name": "a.log", "text": "zorbulator crashed hard"}, ip="198.51.100.50")
        self.assertEqual(st, 200, d)
        self.req("POST", "/rag/api/ask", {"q": "zorbulator"}, ip="198.51.100.51")  # new session, other visitor
        self.assertNotIn("zorbulator crashed", PROMPTS[-1])
        self.req("POST", "/rag/api/ask", {"q": "zorbulator"}, cookie=ck_a, ip="198.51.100.50")
        self.assertIn("zorbulator crashed", PROMPTS[-1])
        st, d, _, _ = self.req("POST", "/rag/api/upload", {"name": "big.txt", "text": "x" * 1_000_001}, cookie=ck_a, ip="198.51.100.50")
        self.assertEqual(st, 413)
        st, d, _, _ = self.req("POST", "/rag/api/upload", {"name": "b.bin", "text": "a\u0000b"}, cookie=ck_a, ip="198.51.100.50")
        self.assertEqual(st, 400)
        for i in range(2):
            self.req("POST", "/rag/api/upload", {"name": f"f{i}.txt", "text": "hello"}, cookie=ck_a, ip="198.51.100.50")
        st, d, _, _ = self.req("POST", "/rag/api/upload", {"name": "f9.txt", "text": "hello"}, cookie=ck_a, ip="198.51.100.50")
        self.assertEqual(st, 400)
        self.assertIn("max 3 files", d["error"])

    def test_bad_requests(self):
        self.assertEqual(self.req("POST", "/rag/api/ask", raw="{bad")[0], 400)
        self.assertEqual(self.req("POST", "/rag/api/ask", {"q": "x" * 2001})[0], 400)
        self.assertEqual(self.req("GET", "/rag/nope")[0], 404)

    def test_request_rate_limit(self):
        old = server.req_limit.per_minute
        server.req_limit.per_minute = 3
        try:
            codes = [self.req("GET", "/rag/api/health", ip="198.51.100.60")[0] for _ in range(4)]
        finally:
            server.req_limit.per_minute = old
        self.assertEqual(codes, [200, 200, 200, 429])


if __name__ == "__main__":
    unittest.main()
