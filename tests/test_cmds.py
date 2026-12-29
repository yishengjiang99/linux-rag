import contextlib
import json
import os
import socket
import sys
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from rag import cmds, live
from datetime import datetime, timezone
from pathlib import Path
import time


REAL_POPEN = subprocess.Popen


@contextlib.contextmanager
def fake_run(side_effect=None, return_value=None):
    """Stand in for a command while still running a real child, to exercise the streaming reader."""
    calls = []

    class Recorder:
        call_args = None
        call_count = 0
        called = False

    rec = Recorder()

    with tempfile.TemporaryDirectory() as tmp:
        def popen(argv, **kw):
            calls.append((argv, kw))
            rec.call_args = ((argv,), kw)
            rec.call_count = len(calls)
            rec.called = True
            r = side_effect(argv, **kw) if side_effect else return_value
            out, err = os.path.join(tmp, "out"), os.path.join(tmp, "err")
            Path(out).write_bytes(r.stdout or b"")
            Path(err).write_bytes(r.stderr or b"")
            code = (f"import sys; sys.stdout.buffer.write(open({out!r}, 'rb').read()); "
                    f"sys.stderr.buffer.write(open({err!r}, 'rb').read()); sys.exit({r.returncode})")
            return REAL_POPEN([sys.executable, "-c", code], **kw)

        with mock.patch("subprocess.Popen", side_effect=popen):
            yield rec


class AllowlistTest(unittest.TestCase):
    def test_unknown_template_rejected(self):
        for t in ("rm", "shell", "tls_expiry; rm -rf /", "", None, 3, "TLS_EXPIRY"):
            with self.assertRaises(cmds.Rejected):
                cmds.validate(t, {})

    def test_templates_without_args_reject_args(self):
        for t in ("tls_expiry", "disk", "memory", "failed_units", "oom_kills"):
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
        with fake_run(side_effect=AssertionError("unexpected command")) as run:
            out = cmds.handle_request(json.dumps({"runs": [
                {"template": "cat_secrets"},
                {"template": "journal_unit", "args": {"unit": "nginx; rm -rf /", "window": "1h"}},
                {"template": "journal_unit", "args": {"unit": "$(id)", "window": "1h"}},
                {"template": "tls_expiry", "args": {"path": "../../../etc/shadow"}},
            ]}))
            self.assertFalse(run.called)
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
        self.assertEqual(self.m("What are the top 5xx paths in the last hour?"),
                         [("nginx_access", {"status": "5xx", "window": "1h"})])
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

        with fake_run(side_effect=fake):
            for t, a in [("disk", {}), ("memory", {}), ("failed_units", {}), ("oom_kills", {}),
                         ("journal_unit", {"unit": "finalcut", "window": "24h"})]:
                cmds.execute(t, a)
        self.assertTrue(calls)
        for argv, kw in calls:
            self.assertIsInstance(argv, list)
            self.assertIs(kw.get("shell"), False)
            self.assertFalse(any(k.startswith("MYSQL_") for k in kw["env"]))
            self.assertNotIn("bash", argv[0])
            self.assertNotIn("sh", argv[0])
        with mock.patch.object(cmds, "run_argv", wraps=cmds.run_argv) as wrapped, \
                fake_run(return_value=subprocess.CompletedProcess([], 0, b"ok", b"")):
            cmds.execute("memory", {})
        self.assertEqual(wrapped.call_args[0][1:3], (cmds.CMD_TIMEOUT, cmds.CMD_MAX_BYTES))
        argvs = [c[0] for c in calls]
        self.assertIn(["df", "-h"], argvs)
        self.assertIn(["df", "-i"], argvs)
        self.assertIn(["free", "-m"], argvs)
        self.assertIn(["systemctl", "--failed", "--no-pager"], argvs)
        self.assertIn(["journalctl", "-u", "finalcut", "--since", "24 hours ago", "--no-pager", "-n", "500"], argvs)

    def test_output_is_redacted_and_capped(self):
        secret = ("password=hunter2secret\nclient 203.0.113.9 connected\nmail bob@example.com\n"
                  "Authorization: Bearer abcdefghijklmnop\n")

        def fake(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, (secret + ("x" * 200_000)).encode(), b"")

        with fake_run(side_effect=fake):
            r = cmds.execute("memory", {})
        for bad in ("hunter2secret", "203.0.113.9", "bob@example.com", "abcdefghijklmnop"):
            self.assertNotIn(bad, r["output"])
        self.assertLessEqual(len(r["output"].encode()), cmds.CMD_MAX_BYTES + 200)
        self.assertIn("truncated", r["output"])
        self.assertEqual(r["cmd"], "free -m")
        self.assertIsInstance(r["ran_at"], float)

    def test_timeout_is_reported(self):
        text, note = cmds.run_argv([sys.executable, "-c", "import time; time.sleep(30)"], 0.2, 1000)
        self.assertEqual((text, note), ("", "timed out"))
        with mock.patch.object(cmds, "run_argv", return_value=("", "timed out")):
            r = cmds.execute("memory", {})
        self.assertIn("timed out", r["output"])

    def test_oom_filter_in_python(self):
        text = b"kernel: normal line\nkernel: Out of memory: Killed process 42 (java)\nkernel: other\n"

        def fake(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, text, b"")

        with fake_run(side_effect=fake) as run:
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

    def test_stream_kills_at_output_cap(self):
        code = "import sys, time\nsys.stdout.write('a' * 100000)\nsys.stdout.flush()\ntime.sleep(30)"
        t = time.monotonic()
        text, note = cmds.run_argv([sys.executable, "-c", code], 5, 1000)
        self.assertEqual(text, "a" * 1000)
        self.assertEqual(note, "output truncated")
        self.assertLess(time.monotonic() - t, 4)

    def test_stream_tail_keeps_latest_bytes(self):
        code = "import sys\nsys.stdout.write('old\\n' * 10000 + 'latest\\n')"
        text, note = cmds.run_argv([sys.executable, "-c", code], 5, 1000, tail=True)
        self.assertEqual(len(text), 1000)
        self.assertTrue(text.endswith("latest\n"))
        self.assertEqual(note, "output truncated")

    def test_tls_total_deadline(self):
        now = [0.0]
        limits = []

        def fake(argv, timeout, max_bytes, tail=False):
            limits.append(timeout)
            now[0] += 4
            return "notAfter=Feb 14 17:03:39 2027 GMT", ""

        with mock.patch.object(cmds, "cert_paths", return_value=[f"/c/{i}/fullchain.pem" for i in range(10)]), \
                mock.patch.object(cmds, "run_argv", side_effect=fake), \
                mock.patch.object(cmds.time, "monotonic", side_effect=lambda: now[0]):
            r = cmds.execute("tls_expiry", {})
        self.assertEqual(limits, [5, 5, 5, 3])
        self.assertIn("6 certificates skipped", r["output"])


class AccessRoutingTest(unittest.TestCase):
    units = ["linux-rag", "linux-rag-live", "nginx", "mysql", "finalcut"]

    def m(self, q):
        return cmds.match(q, self.units)

    def test_reported_question(self):
        q = "What are the top 4xx URI in the last day according to nginx or httpd logs"
        self.assertEqual(self.m(q), [("nginx_access", {"status": "4xx", "window": "24h"})])

    def test_access_routing(self):
        cases = [
            ("Any 404 errors in nginx logs?", "404", "1h"),
            ("nginx 403s today", "403", "24h"),
            ("Which requests returned 403 in the last 6 hours?", "403", "6h"),
            ("client errors in httpd", "4xx", "1h"),
            ("pages not found according to apache logs", "4xx", "1h"),
            ("top URIs in apache access log over the past day", "all", "24h"),
            ("most requested paths in httpd", "all", "1h"),
            ("Why is nginx returning 502 right now?", "502", "1h"),
            ("Show nginx access logs for the last 24 hours", "all", "24h"),
        ]
        for q, status, window in cases:
            with self.subTest(q=q):
                self.assertEqual(self.m(q), [("nginx_access", {"status": status, "window": window})])
        self.assertEqual(self.m("nginx 4xx and 5xx today"), [
            ("nginx_access", {"status": "4xx", "window": "24h"}),
            ("nginx_access", {"status": "5xx", "window": "24h"}),
        ])

    def test_service_logs_still_use_journal(self):
        self.assertEqual(self.m("Any errors in the nginx journal in the last hour?"),
                         [("journal_unit", {"unit": "nginx", "window": "1h"})])
        self.assertEqual(self.m("httpd errors today"),
                         [("journal_unit", {"unit": "nginx", "window": "24h"})])
        self.assertEqual(self.m("Any errors in the finalcut logs in the last hour?"),
                         [("journal_unit", {"unit": "finalcut", "window": "1h"})])

    def test_access_args_validated(self):
        self.assertEqual(cmds.validate("nginx_5xx", {}), {"status": "5xx", "window": "1h"})
        for st in ("4xx", "5xx", "400", "404", "502", "599", "all"):
            for w in ("1h", "6h", "24h"):
                self.assertEqual(cmds.validate("nginx_access", {"status": st, "window": w}),
                                 {"status": st, "window": w})
        for st in ("3xx", "2xx", "200", "399", "600", "404; rm -rf /", "$(id)", "../4xx",
                   "4XX", "404\n", "", None, 404, ["404"], {"4xx": 1}):
            with self.subTest(status=st), self.assertRaises(cmds.Rejected):
                cmds.validate("nginx_access", {"status": st, "window": "1h"})
        for w in ("7d", "24 hours ago", "1h; id", "$(id)", "", None, 24, ["24h"]):
            with self.subTest(window=w), self.assertRaises(cmds.Rejected):
                cmds.validate("nginx_access", {"status": "4xx", "window": w})
        with self.assertRaises(cmds.Rejected):
            cmds.validate("nginx_access", {"status": "4xx", "path": "/etc/shadow"})
        with self.assertRaises(cmds.Rejected):
            cmds.validate("nginx_5xx", {"status": "4xx"})


def access_line(now, ago, target, status, client="203.0.113.9", user="-"):
    ts = datetime.fromtimestamp(now - ago, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{client} - {user} [{ts}] "GET {target} HTTP/1.1" {status} 12 "-" "curl/8"\n'


class AccessLogTest(unittest.TestCase):
    now = datetime(2026, 12, 29, 22, 0, 0, tzinfo=timezone.utc).timestamp()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "access.log")
        line = lambda *a, **k: access_line(self.now, *a, **k)
        rotated = [
            line(30 * 3600, "/outside-day", 404),
            line(20 * 3600, "/wp-login.php?token=rotatedsecret", 404),
            line(8 * 3600, "/wp-login.php?user=alice@example.com", 403),
        ]
        current = [
            line(5 * 3600, "/older-today", 404),
            line(1800, "/wp-login.php?token=abc123xyz", 404, user="privateuser"),
            line(1200, "/admin", 403, client="2001:db8::1"),
            line(600, "/ok", 200),
            line(300, "/api", 502),
            line(120, "/user/bob@example.com", 404),
            line(60, "/ip/198.51.100.7#fragment", 401),
            "not a log line\n",
            line(-60, "/future", 404),
        ]
        Path(self.path + ".1").write_text("".join(rotated))
        Path(self.path).write_text("".join(current))

    def run_access(self, template="nginx_access", status="4xx", window="24h", cap=65536):
        cfg = dict(live.settings(), nginx_access=self.path)
        args = {"status": status, "window": window}
        with mock.patch("subprocess.Popen", side_effect=AssertionError("no subprocess for access logs")):
            return cmds.execute(template, args, cfg=cfg,
                                ccfg={"timeout": 5, "max_bytes": cap, "cert_glob": ""},
                                clock=lambda: self.now)

    def test_day_window_reads_rotated_log_and_filters_time(self):
        r = self.run_access()
        out = r["output"]
        self.assertIn(self.path + ".1", r["cmd"])
        self.assertIn("7 4xx responses out of 9 requests", out)
        self.assertIn("status breakdown: 401=1, 403=2, 404=4", out)
        self.assertIn("  3 /wp-login.php", out)
        self.assertLess(out.index("/wp-login.php"), out.index("/admin"))
        for absent in ("/outside-day", "/future", "/ok", "/api"):
            self.assertNotIn(absent, out)

    def test_short_window_skips_unneeded_rotated_log(self):
        r = self.run_access(window="1h")
        self.assertNotIn(self.path + ".1", r["cmd"])
        self.assertIn("4 4xx responses out of 6 requests", r["output"])
        self.assertNotIn("/older-today", r["output"])

    def test_specific_code_and_old_alias(self):
        out = self.run_access(status="403")["output"]
        self.assertIn("status breakdown: 403=2", out)
        self.assertNotIn("404=", out)
        out = self.run_access(template="nginx_5xx", status="5xx", window="1h")["output"]
        self.assertIn("1 5xx responses", out)
        self.assertIn("/api 502", out)

    def test_redaction_and_query_stripping(self):
        out = self.run_access()["output"]
        for bad in ("203.0.113.9", "2001:db8::1", "198.51.100.7", "alice@example.com",
                    "bob@example.com", "rotatedsecret", "abc123xyz", "privateuser", "fragment", "?"):
            self.assertNotIn(bad, out)
        self.assertIn("[IP]", out)
        self.assertIn("[EMAIL]", out)

    def test_limits_and_offset_timestamps(self):
        lines = [access_line(self.now, 100 - i, f"/p{i}", 404) for i in range(30)]
        # 21:59 UTC written as 13:59 at -08:00
        lines.append('203.0.113.9 - - [29/Dec/2026:13:59:30 -0800] "GET /offset HTTP/1.1" 404 1 "-" "-"\n')
        Path(self.path).write_text("".join([access_line(self.now, 2 * 86400, "/old", 200)] + lines))
        out = self.run_access()["output"]
        self.assertIn("31 4xx responses", out)
        self.assertIn("top 20 paths:", out)
        self.assertIn("latest 20 matching entries", out)
        self.assertEqual(out.split("latest 20 matching entries (newest first):\n")[1].splitlines()[0].split()[-2],
                         "/offset")
        r = self.run_access(cap=400)
        self.assertLessEqual(len(r["output"].encode()), 400)
        self.assertIn("nginx access log", r["output"])
        self.assertIn("truncated", r["output"])

    def test_prompt_includes_full_report(self):
        r = self.run_access()
        from rag import server
        hit = {"title": "cmd nginx_access", "path": r["cmd"], "loc": "", "corpus": "cmd",
               "body": r["output"] + "\n" + "x" * 2100 + "END", "score": 0, "ran_at": self.now}
        messages, _ = server.build_prompt("top 4xx", [hit])
        self.assertIn("END", messages[1]["content"])

    def test_denied_rotated_symlink_is_not_read(self):
        d = self.tmp.name
        secret = os.path.join(d, "private.env")
        Path(secret).write_text(access_line(self.now, 7200, "/secret-data", 404))
        os.unlink(self.path + ".1")
        os.symlink(secret, self.path + ".1")
        out = self.run_access()["output"]
        self.assertNotIn("/secret-data", out)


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
        with fake_run(return_value=subprocess.CompletedProcess([], 0, b"Mem: 1 2 3", b"")):
            d = self.serve_one(b'CMD {"runs":[{"template":"memory","args":{}}]}\n')
        self.assertEqual(d["results"][0]["cmd"], "free -m")
        self.assertIn("Mem: 1 2 3", d["results"][0]["output"])

    def test_cmd_request_rejects_unknown(self):
        with fake_run(side_effect=AssertionError("unexpected command")) as run:
            d = self.serve_one(b'CMD {"runs":[{"template":"bash","args":{"c":"id"}}]}\n')
            self.assertFalse(run.called)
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
