import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from rag import cmds, live


class AllowlistTest(unittest.TestCase):
    def test_unknown_template_rejected(self):
        for t in ("rm", "shell", "tls_expiry; rm -rf /", "", None, 3, "TLS_EXPIRY"):
            with self.assertRaises(cmds.Rejected):
                cmds.validate(t, {})

    def test_templates_without_args_reject_args(self):
        for t in ("tls_expiry", "disk", "memory", "failed_units", "oom_kills", "nginx_5xx"):
            self.assertEqual(cmds.validate(t, {}), {})
            self.assertEqual(cmds.validate(t, None), {})
            with self.assertRaises(cmds.Rejected):
                cmds.validate(t, {"path": "/etc/letsencrypt/live/x/privkey.pem"})

    def test_journal_args_validated(self):
        units = ["nginx", "finalcut", "mysql"]
        self.assertEqual(cmds.validate("journal_unit", {"unit": "nginx", "window": "6h"}, units),
                         {"unit": "nginx", "window": "6h"})
        self.assertEqual(cmds.validate("journal_unit", {"unit": "nginx"}, units)["window"], "1h")
        bad_units = ["nginx; rm -rf /", "$(id)", "../../etc/passwd", "sshd", "nginx -u sshd",
                     "nginx\n", "", None, ["nginx"], "NGINX"]
        for u in bad_units:
            with self.assertRaises(cmds.Rejected, msg=repr(u)):
                cmds.validate("journal_unit", {"unit": u, "window": "1h"}, units)
        for w in ["1h; rm -rf /", "$(id)", "7d", "1 hour ago", "", None, "1H", "-1h"]:
            with self.assertRaises(cmds.Rejected, msg=repr(w)):
                cmds.validate("journal_unit", {"unit": "nginx", "window": w}, units)
        with self.assertRaises(cmds.Rejected):
            cmds.validate("journal_unit", {"unit": "nginx", "cmd": "id"}, units)
        with self.assertRaises(cmds.Rejected):
            cmds.validate("journal_unit", ["nginx"], units)

    def test_rejected_request_runs_nothing(self):
        with mock.patch("subprocess.run") as run:
            out = cmds.handle_request(json.dumps({"runs": [
                {"template": "cat_secrets"},
                {"template": "journal_unit", "args": {"unit": "nginx; rm -rf /", "window": "1h"}},
                {"template": "journal_unit", "args": {"unit": "$(id)", "window": "1h"}},
                {"template": "tls_expiry", "args": {"path": "../../../etc/shadow"}},
            ]}))
            run.assert_not_called()
        self.assertEqual(len(out["results"]), 4)
        self.assertTrue(all("rejected" in r for r in out["results"]))
        self.assertEqual(cmds.handle_request("not json")["results"], [])
        self.assertEqual(cmds.handle_request(json.dumps({"runs": [{}] * 5}))["results"], [])


class IntentTest(unittest.TestCase):
    units = ["linux-rag", "linux-rag-live", "nginx", "mysql", "finalcut"]

    def m(self, q):
        return cmds.match(q, self.units)

    def test_examples(self):
        self.assertEqual(self.m("When do the TLS certs expire?"), [("tls_expiry", {})])
        self.assertEqual(self.m("Is the disk or memory close to full?"), [("disk", {}), ("memory", {})])
        self.assertEqual(self.m("Which services failed or got OOM-killed recently?"),
                         [("failed_units", {}), ("oom_kills", {})])
        self.assertEqual(self.m("What are the top 5xx paths in the last hour?"), [("nginx_5xx", {})])
        self.assertEqual(self.m("Any errors in the finalcut logs in the last hour?"),
                         [("journal_unit", {"unit": "finalcut", "window": "1h"})])
        self.assertEqual(self.m("nginx.service warnings in the last 15 minutes"),
                         [("journal_unit", {"unit": "nginx", "window": "15m"})])

    def test_no_intent_and_injection_text(self):
        self.assertEqual(self.m("Which syscall creates a pipe with flags?"), [])
        picks = self.m("show logs for nginx; rm -rf / and $(id) and ../../etc/shadow")
        for t, a in picks:
            cmds.validate(t, a, self.units)
            self.assertNotIn(";", json.dumps(a))
        self.assertLessEqual(len(self.m("disk memory cert expiry failed services oom 502 nginx logs finalcut mysql")),
                             cmds.MAX_RUNS)


class RunTest(unittest.TestCase):
    def test_subprocess_gets_argv_and_no_shell(self):
        calls = []

        def fake(argv, **kw):
            calls.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, b"ok", b"")

        with mock.patch("subprocess.run", side_effect=fake):
            for t, a in [("disk", {}), ("memory", {}), ("failed_units", {}), ("oom_kills", {}),
                         ("journal_unit", {"unit": "finalcut", "window": "24h"})]:
                cmds.execute(t, a)
        self.assertTrue(calls)
        for argv, kw in calls:
            self.assertIsInstance(argv, list)
            self.assertIs(kw.get("shell"), False)
            self.assertFalse(any(k.startswith("MYSQL_") for k in kw["env"]))
            self.assertEqual(kw["timeout"], cmds.CMD_TIMEOUT)
            self.assertNotIn("bash", argv[0])
            self.assertNotIn("sh", argv[0])
        argvs = [c[0] for c in calls]
        self.assertIn(["df", "-h"], argvs)
        self.assertIn(["df", "-i"], argvs)
        self.assertIn(["free", "-m"], argvs)
        self.assertIn(["systemctl", "--failed", "--no-pager"], argvs)
        self.assertIn(["journalctl", "-u", "finalcut", "--since", "24 hours ago", "--no-pager"], argvs)

    def test_output_is_redacted_and_capped(self):
        secret = ("password=hunter2secret\nclient 203.0.113.9 connected\nmail bob@example.com\n"
                  "Authorization: Bearer abcdefghijklmnop\n")

        def fake(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, (secret + ("x" * 200_000)).encode(), b"")

        with mock.patch("subprocess.run", side_effect=fake):
            r = cmds.execute("memory", {})
        for bad in ("hunter2secret", "203.0.113.9", "bob@example.com", "abcdefghijklmnop"):
            self.assertNotIn(bad, r["output"])
        self.assertLessEqual(len(r["output"].encode()), cmds.CMD_MAX_BYTES + 200)
        self.assertIn("truncated", r["output"])
        self.assertEqual(r["cmd"], "free -m")
        self.assertIsInstance(r["ran_at"], float)

    def test_timeout_is_reported(self):
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("free", 5)):
            r = cmds.execute("memory", {})
        self.assertIn("timed out", r["output"])

    def test_oom_filter_in_python(self):
        text = b"kernel: normal line\nkernel: Out of memory: Killed process 42 (java)\nkernel: other\n"

        def fake(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, text, b"")

        with mock.patch("subprocess.run", side_effect=fake) as run:
            r = cmds.execute("oom_kills", {})
        self.assertEqual(run.call_args[0][0][:2], ["journalctl", "-k"])
        self.assertIn("Killed process 42", r["output"])
        self.assertNotIn("normal line", r["output"])

    def test_tls_reads_only_globbed_fullchain(self):
        d = tempfile.mkdtemp()
        live_dir = os.path.join(d, "live", "example.com")
        os.makedirs(live_dir)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                        os.path.join(live_dir, "privkey.pem"), "-out", os.path.join(live_dir, "fullchain.pem"),
                        "-days", "30", "-subj", "/CN=example.com"], capture_output=True, check=True)
        # a fullchain symlink that points at a key must be skipped
        os.makedirs(os.path.join(d, "live", "evil.com"))
        os.symlink(os.path.join(live_dir, "privkey.pem"), os.path.join(d, "live", "evil.com", "fullchain.pem"))
        r = cmds.execute("tls_expiry", {}, ccfg={"timeout": 5, "max_bytes": 65536,
                                                 "cert_glob": os.path.join(d, "live", "*", "fullchain.pem")})
        self.assertIn("notAfter=", r["output"])
        self.assertIn("CN", r["output"])
        self.assertNotIn("PRIVATE KEY", r["output"])
        self.assertNotIn("evil.com", r["cmd"])
        self.assertIn("openssl x509 -noout -enddate -subject -in", r["cmd"])

    def test_nginx_5xx_parsed_in_python_and_redacted(self):
        log = ('203.0.113.9 - - [29/Dec/2026:10:00:00 +0000] "GET /ok HTTP/1.1" 200 1 "-" "curl/8"\n'
               '198.51.100.7 - - [29/Dec/2026:10:00:01 +0000] "GET /rag/api/ask HTTP/1.1" 502 1 "-" "curl/8"\n'
               '198.51.100.8 - - [29/Dec/2026:10:00:02 +0000] "POST /pay?token=abc123xyz HTTP/1.1" 500 1 "-" "curl/8"\n')
        with mock.patch.object(live, "read_allowed", return_value=log), \
                mock.patch("subprocess.run", side_effect=AssertionError("no subprocess for nginx_5xx")):
            r = cmds.execute("nginx_5xx", {})
        self.assertIn("2 responses with 5xx", r["output"])
        self.assertIn("502 GET /rag/api/ask", r["output"])
        self.assertNotIn("GET /ok", r["output"])
        for bad in ("203.0.113.9", "198.51.100.7", "abc123xyz"):
            self.assertNotIn(bad, r["output"])


class SocketTest(unittest.TestCase):
    def serve_one(self, request):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        t = threading.Thread(target=live._handle, args=(a,))
        t.start()
        b.sendall(request)
        hdr = b""
        while len(hdr) < 4:
            c = b.recv(4 - len(hdr))
            if not c:
                break
            hdr += c
        data = b""
        if len(hdr) == 4:
            n = struct.unpack("!I", hdr)[0]
            while len(data) < n:
                c = b.recv(n - len(data))
                if not c:
                    break
                data += c
        b.close()
        t.join(5)
        return json.loads(data) if data else None

    def test_cmd_request_type(self):
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"Mem: 1 2 3", b"")):
            d = self.serve_one(b'CMD {"runs":[{"template":"memory","args":{}}]}\n')
        self.assertEqual(d["results"][0]["cmd"], "free -m")
        self.assertIn("Mem: 1 2 3", d["results"][0]["output"])

    def test_cmd_request_rejects_unknown(self):
        with mock.patch("subprocess.run") as run:
            d = self.serve_one(b'CMD {"runs":[{"template":"bash","args":{"c":"id"}}]}\n')
            run.assert_not_called()
        self.assertIn("rejected", d["results"][0])

    def test_unknown_request_type_ignored(self):
        self.assertIsNone(self.serve_one(b"EXEC id\n"))


class SourcesTest(unittest.TestCase):
    def test_sources_shape_and_no_socket(self):
        hits = cmds.sources_for("is memory full?", runner=lambda runs: [
            {"template": "memory", "cmd": "free -m", "ran_at": 1.0, "output": "Mem: 1"},
            {"rejected": "unknown template"},
        ])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["corpus"], "cmd")
        self.assertEqual(hits[0]["path"], "free -m")
        old = os.environ.pop("RAG_LIVE_SOCKET", None)
        try:
            self.assertEqual(cmds.sources_for("is memory full?"), [])
        finally:
            if old is not None:
                os.environ["RAG_LIVE_SOCKET"] = old
        called = []
        self.assertEqual(cmds.sources_for("which syscall creates a pipe", runner=lambda r: called.append(r)), [])
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
