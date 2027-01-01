"""Tests for allowlisted admin actions, Explore endpoint, and audit logging.

All subprocess execution is mocked; no real actions ever run in tests.
"""
from contextlib import ExitStack
import http.client
import json
import os
import signal
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rag import actions, cmds, grok
from rag.index import write_db


class ActionsUnitTest(unittest.TestCase):
    def setUp(self):
        actions.reset_state()
        self.tmp = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp.name, "actions.log")
        self.cg_root = os.path.join(self.tmp.name, "cgroup")
        cg_dir = os.path.join(self.cg_root, "system.slice", "finalcut.service")
        os.makedirs(cg_dir, exist_ok=True)
        Path(cg_dir, "cgroup.procs").write_text("4000\n4001\n4002\n")
        self.proc = os.path.join(self.tmp.name, "proc")
        for pid in (4000, 4001, 4002):
            self.set_start(pid, 1000 + pid)
        self.stack = ExitStack()
        self.stack.enter_context(patch.object(actions, "PROC_ROOT", self.proc))
        self.pidfd_open = self.stack.enter_context(patch.object(actions.os, "pidfd_open", side_effect=lambda pid: pid + 10000))
        real_close = os.close
        self.closed = []
        def close(fd):
            if fd in (14000, 14001, 14002):
                self.closed.append(fd)
            else:
                real_close(fd)
        self.stack.enter_context(patch.object(actions.os, "close", side_effect=close))
        self.send_signal = self.stack.enter_context(patch.object(actions.signal, "pidfd_send_signal"))
        self.setpriority = self.stack.enter_context(patch.object(actions.os, "setpriority"))

    def set_start(self, pid, start):
        d = Path(self.proc, str(pid))
        d.mkdir(parents=True, exist_ok=True)
        fields = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 5
        Path(d, "stat").write_text(f"{pid} (worker (test)) " + " ".join(fields) + "\n")

    def tearDown(self):
        self.stack.close()
        self.tmp.cleanup()

    def test_allowlist_enforcement(self):
        with self.assertRaises(actions.Rejected):
            actions.validate_args("drop_caches", {})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("sysctl_write", {"key": "vm.swappiness"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("service_restart", {"unit": "mysql.service"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("service_restart", {"unit": "linux-rag-live.service"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("service_restart", {"unit": "ssh.service"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("service_reload", {"unit": "finalcut.service"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("trace_strace", {"unit": "mysql.service", "seconds": 5})
        self.assertEqual(
            actions.validate_args("service_reload", {"unit": "nginx.service"}),
            {"unit": "nginx.service"},
        )

    def test_arg_validation(self):
        with self.assertRaises(actions.Rejected):
            actions.validate_args("proc_renice", {"unit": "finalcut.service", "pid": 4001, "nice": -1, "candidate_token": "tok123456"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("proc_renice", {"unit": "finalcut.service", "pid": 4001, "nice": 20, "candidate_token": "tok123456"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("proc_renice", {"unit": "finalcut.service", "pid": 4001, "nice": True, "candidate_token": "tok123456"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("proc_renice", {"unit": "finalcut.service", "pid": 1, "nice": 10, "candidate_token": "tok123456"})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("trace_strace", {"unit": "nginx.service", "seconds": 11})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("trace_strace", {"unit": "nginx.service", "seconds": 0})
        with self.assertRaises(actions.Rejected):
            actions.validate_args("certbot_dry_run", {"extra": "nope"})

    def test_nginx_test_failure_aborts_reload_and_restart(self):
        calls = []

        def fake_run(argv, timeout=15, max_bytes=65536):
            calls.append(argv)
            if argv == ["nginx", "-t"]:
                return 1, "nginx: configuration file /etc/nginx/nginx.conf test failed", ""
            return 0, "ok", ""

        with patch.object(actions, "run_argv", side_effect=fake_run):
            r1 = actions.execute("service_reload", {"unit": "nginx.service"}, session_hash="abc123", log_path=self.log_path)
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["exit_code"], 1)
            self.assertIn("aborted reload", r1["output"])
            self.assertEqual(calls, [["nginx", "-t"]])

            calls.clear()
            r2 = actions.execute("service_restart", {"unit": "nginx.service"}, session_hash="abc123", log_path=self.log_path)
            self.assertFalse(r2["ok"])
            self.assertIn("aborted restart", r2["output"])
            self.assertEqual(calls, [["nginx", "-t"]])

    def test_certbot_renew_requires_recent_dry_run(self):
        calls = []

        def fake_run(argv, timeout=15, max_bytes=65536):
            calls.append(argv)
            return 0, "Congratulations, all simulated renewals succeeded", ""

        t = [1000.0]
        with patch.object(actions, "run_argv", side_effect=fake_run):
            with self.assertRaises(actions.Rejected):
                actions.execute("certbot_renew", {}, clock=lambda: t[0], log_path=self.log_path)
            self.assertEqual(calls, [])

            r_dry = actions.execute("certbot_dry_run", {}, clock=lambda: t[0], log_path=self.log_path)
            self.assertTrue(r_dry["ok"])
            self.assertEqual(len(calls), 1)
            self.assertRegex(calls[0][5], r"^--unit=linux-rag-certbot-[0-9a-f]{16}$")
            self.assertEqual(calls[0], [
                "/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet", calls[0][5],
                "-p", "TimeoutStartSec=300", "-p", "RuntimeMaxSec=300",
                "/usr/bin/certbot", "renew", "--no-random-sleep-on-renew", "--dry-run", "--non-interactive"])

            t[0] += 120.0
            r_real = actions.execute("certbot_renew", {}, clock=lambda: t[0], log_path=self.log_path)
            self.assertTrue(r_real["ok"])
            self.assertRegex(calls[-1][5], r"^--unit=linux-rag-certbot-[0-9a-f]{16}$")
            self.assertEqual(calls[-1], [
                "/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet", calls[-1][5],
                "-p", "TimeoutStartSec=300", "-p", "RuntimeMaxSec=300",
                "/usr/bin/certbot", "renew", "--no-random-sleep-on-renew", "--non-interactive"])
            self.assertNotEqual(calls[0][5], calls[-1][5])

            t[0] += 700.0  # > 10 minutes
            with self.assertRaises(actions.Rejected):
                actions.execute("certbot_renew", {}, clock=lambda: t[0], log_path=self.log_path)

    def test_web_service_loads_action_key_as_credential(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("linux-rag.service", "linux-rag-live.service"):
            lines = (root / "deploy" / name).read_text().splitlines()
            self.assertIn("LoadCredential=action.key:/etc/linux-rag/action.key", lines)
        web = (root / "deploy" / "linux-rag.service").read_text().splitlines()
        self.assertIn("User=linux-rag", web)

    def test_certbot_exact_arguments(self):
        base = [
            "/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet",
            "--unit=linux-rag-certbot-0123456789abcdef",
            "-p", "TimeoutStartSec=300", "-p", "RuntimeMaxSec=300",
            "/usr/bin/certbot", "renew", "--no-random-sleep-on-renew",
        ]
        self.assertEqual(actions.certbot_argv(True, "0123456789abcdef"),
                         base + ["--dry-run", "--non-interactive"])
        self.assertEqual(actions.certbot_argv(False, "0123456789abcdef"),
                         base + ["--non-interactive"])

    def test_failed_certbot_transient_unit_does_not_allow_renew(self):
        with patch.object(actions, "run_argv", return_value=(1, "renewal failed", "")) as run:
            r = actions.execute("certbot_dry_run", {}, log_path=self.log_path)
            self.assertFalse(r["ok"])
            with self.assertRaises(actions.Rejected):
                actions.execute("certbot_renew", {}, log_path=self.log_path)
            self.assertEqual(run.call_count, 1)

    def test_web_server_restart_is_audited_before_nonblocking_request(self):
        calls = []

        def fake_run(argv, timeout=15, max_bytes=65536):
            calls.append(argv)
            lines = Path(self.log_path).read_text().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["action"], "service_restart")
            self.assertEqual(rec["args"], {"unit": "linux-rag.service"})
            self.assertEqual(rec["session_hash"], "abc123")
            return 0, "", ""

        args = {"unit": "linux-rag.service"}
        expected = ["systemctl", "--no-block", "restart", "linux-rag.service"]
        with patch.object(actions, "run_argv", side_effect=fake_run):
            r = actions.execute("service_restart", args, session_hash="abc123", log_path=self.log_path)
        self.assertTrue(r["ok"])
        self.assertEqual(calls, [expected])
        self.assertIn("restart scheduled", r["output"])
        self.assertEqual(actions.preview_argv("service_restart", args), expected)
        self.assertEqual(len(Path(self.log_path).read_text().splitlines()), 1)

    def test_web_server_restart_aborts_if_audit_fails(self):
        with patch.object(actions, "write_audit", side_effect=OSError("no log")), \
                patch.object(actions, "run_argv") as run:
            with self.assertRaises(actions.Rejected):
                actions.execute("service_restart", {"unit": "linux-rag.service"}, log_path=self.log_path)
            run.assert_not_called()

    def test_helper_sandbox_keeps_minimal_permissions(self):
        unit = Path(__file__).resolve().parent.parent / "deploy" / "linux-rag-live.service"
        settings = {}
        for line in unit.read_text().splitlines():
            if line and not line.startswith(("#", "[")) and "=" in line:
                k, _, v = line.partition("=")
                settings[k] = v
        self.assertEqual(settings["CapabilityBoundingSet"].split(),
                         ["CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE", "CAP_KILL", "CAP_SYS_NICE"])
        self.assertEqual(settings["RestrictAddressFamilies"].split(), ["AF_UNIX", "AF_NETLINK"])
        self.assertEqual(settings["ReadWritePaths"].split(), ["/var/log/linux-rag"])
        self.assertEqual(settings["ProtectSystem"], "strict")
        self.assertEqual(settings["NoNewPrivileges"], "yes")

    def test_proc_kill_requires_prior_term_and_forbids_mainpid(self):
        calls = []

        def fake_run(argv, timeout=15, max_bytes=65536):
            calls.append(argv)
            if argv[:2] == ["systemctl", "show"]:
                return 0, "MainPID=4000\nControlGroup=/system.slice/finalcut.service\n", ""
            return 0, "", ""

        with patch.object(actions, "run_argv", side_effect=fake_run):
            # MainPID rejected
            with self.assertRaises(actions.Rejected):
                actions.execute("proc_term", {"unit": "finalcut.service", "pid": 4000}, cgroup_root=self.cg_root, log_path=self.log_path)
            # PID outside cgroup rejected
            with self.assertRaises(actions.Rejected):
                actions.execute("proc_term", {"unit": "finalcut.service", "pid": 9999}, cgroup_root=self.cg_root, log_path=self.log_path)
            # SIGKILL without prior SIGTERM rejected
            with self.assertRaises(actions.Rejected):
                actions.execute("proc_kill", {"unit": "finalcut.service", "pid": 4001}, cgroup_root=self.cg_root, log_path=self.log_path)
            # SIGTERM succeeds, then SIGKILL succeeds
            args = {"unit": "finalcut.service", "pid": 4001}
            with self.assertRaises(actions.Rejected):
                actions.execute("proc_kill", args, start_time=5001, cgroup_root=self.cg_root, log_path=self.log_path)
            r1 = actions.execute("proc_term", args, start_time=5001, cgroup_root=self.cg_root, log_path=self.log_path)
            self.assertTrue(r1["ok"])
            self.send_signal.assert_called_once_with(14001, signal.SIGTERM)
            r2 = actions.execute("proc_kill", args, start_time=5001, cgroup_root=self.cg_root, log_path=self.log_path)
            self.assertTrue(r2["ok"])
            self.send_signal.assert_called_with(14001, signal.SIGKILL)
            self.assertEqual(self.closed, [14001, 14001])

    def test_reused_pid_is_never_signaled_or_reniced(self):
        def fake_run(argv, timeout=15, max_bytes=65536):
            if argv[:2] == ["systemctl", "show"]:
                return 0, "MainPID=4000\nControlGroup=/system.slice/finalcut.service\n", ""
            if argv[0] == "ps":
                return 0, "4000 1 0 0.1 1000 main\n4001 4000 0 99.0 5000 worker\n", ""
            raise AssertionError(f"unexpected command: {argv}")

        kw = dict(cgroup_root=self.cg_root, log_path=self.log_path)
        base = {"unit": "finalcut.service", "pid": 4001}
        with patch.object(actions, "run_argv", side_effect=fake_run):
            listed = actions.execute("list_unit_procs", {"unit": "finalcut.service"}, **kw)
            self.assertEqual({c["pid"]: c["start_time"] for c in listed["candidates"]}, {4000: 5000, 4001: 5001})
            actions.execute("proc_term", base, start_time=5001, **kw)
            self.send_signal.reset_mock()

            # SIGKILL cannot inherit a SIGTERM sent to the previous process with this PID.
            self.set_start(4001, 9000)
            with self.assertRaises(actions.Rejected):
                actions.execute("proc_kill", base, start_time=9000, **kw)
            for action, extra in (("proc_term", {}), ("proc_renice", {"nice": 10})):
                with self.assertRaisesRegex(actions.Rejected, "changed"):
                    actions.execute(action, dict(base, **extra), start_time=5001, **kw)
            self.send_signal.assert_not_called()
            self.setpriority.assert_not_called()

            # The process may also change just before renice applies the priority.
            self.set_start(4001, 5001)
            with patch.object(actions, "process_start_time", side_effect=[5001, 9000]):
                with self.assertRaisesRegex(actions.Rejected, "changed"):
                    actions.execute("proc_renice", dict(base, nice=10), start_time=5001, **kw)
            self.setpriority.assert_not_called()

            for after in (9000, OSError("gone")):
                with patch.object(actions, "process_start_time", side_effect=[5001, 5001, after]):
                    r = actions.execute("proc_renice", dict(base, nice=10), start_time=5001, **kw)
                self.assertFalse(r["ok"])
                self.assertIn("during renice", r["output"])
                rec = json.loads(Path(self.log_path).read_text().splitlines()[-1])
                self.assertIn("during renice", rec["warning"])
                self.assertIn("during renice", actions.read_audit_log(log_path=self.log_path))
            self.setpriority.reset_mock()

            r = actions.execute("proc_renice", dict(base, nice=10), start_time=5001, **kw)
            self.assertTrue(r["ok"])
            self.assertNotIn("warning", json.loads(Path(self.log_path).read_text().splitlines()[-1]))
            self.setpriority.assert_called_once_with(os.PRIO_PROCESS, 4001, 10)
            self.assertEqual(self.pidfd_open.call_count, len(self.closed))

            # Moving out of the cgroup between the two checks also blocks the signal.
            def move(pid):
                Path(self.cg_root, "system.slice", "finalcut.service", "cgroup.procs").write_text("4000\n")
                return pid + 10000
            self.pidfd_open.side_effect = move
            with self.assertRaisesRegex(actions.Rejected, "not inside"):
                actions.execute("proc_term", base, start_time=5001, **kw)
            self.send_signal.assert_not_called()

    def test_trace_redaction_and_cgroup_filtering(self):
        def fake_run(argv, timeout=15, max_bytes=65536):
            if argv[:2] == ["systemctl", "show"]:
                return 0, "MainPID=4000\nControlGroup=/system.slice/finalcut.service\n", ""
            if argv[0] == "timeout":
                return 124, "Authorization: Bearer supersecrettoken123456\n% time  seconds  syscall\n50.0  0.01  epoll_wait\n", ""
            if argv == ["ss", "-tanp"]:
                return 0, (
                    "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'ESTAB  0      0      127.0.0.1:8000     203.0.113.42:54321 users:(("python3",pid=4001,fd=7))\n'
                    'ESTAB  0      0      127.0.0.1:3306     127.0.0.1:44444     users:(("mysqld",pid=9999,fd=9))\n'
                ), ""
            return 0, "", ""

        with patch.object(actions, "run_argv", side_effect=fake_run):
            r_strace = actions.execute("trace_strace", {"unit": "finalcut.service", "seconds": 3}, cgroup_root=self.cg_root, log_path=self.log_path)
            self.assertTrue(r_strace["ok"])
            self.assertNotIn("supersecrettoken123456", r_strace["output"])
            self.assertIn("epoll_wait", r_strace["output"])

            r_ss = actions.execute("trace_sockets", {"unit": "finalcut.service"}, cgroup_root=self.cg_root, log_path=self.log_path)
            self.assertTrue(r_ss["ok"])
            self.assertIn("pid=4001", r_ss["output"])
            self.assertNotIn("mysqld", r_ss["output"])
            self.assertNotIn("203.0.113.42", r_ss["output"])

    def test_audit_log_written_and_readable_via_cmds(self):
        def fake_run(argv, timeout=15, max_bytes=65536):
            return 0, "ok", ""

        with patch.object(actions, "run_argv", side_effect=fake_run):
            actions.execute("service_reload", {"unit": "nginx.service"}, session_hash="deadbeef01", log_path=self.log_path)
        self.assertTrue(os.path.exists(self.log_path))
        self.assertEqual(stat.S_IMODE(os.stat(self.log_path).st_mode), 0o640)
        lines = Path(self.log_path).read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertEqual(rec["session_hash"], "deadbeef01")
        self.assertEqual(rec["action"], "service_reload")
        self.assertEqual(rec["args"], {"unit": "nginx.service"})
        self.assertEqual(rec["exit_code"], 0)
        self.assertIn("duration_ms", rec)

        self.assertEqual(cmds.match("What actions ran today?"), [("action_log", {"window": "24h"})])
        with patch.dict(os.environ, {"RAG_ACTION_LOG": self.log_path}):
            res = cmds.execute("action_log", {"window": "24h"})
            self.assertIn("service_reload", res["output"])
            self.assertIn("exit=0", res["output"])


class ActionsServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from rag import server as srv_mod
        cls.server = srv_mod
        cls.srv = srv_mod.ThreadingHTTPServer(("127.0.0.1", 0), srv_mod.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        actions.reset_state()
        with self.server.unit_cooldowns_lock:
            self.server.unit_cooldowns.clear()
        os.environ["RAG_ADMIN_PASSWORD"] = "correct-horse-battery"

    def req(self, method, path, body=None, cookie=None, ip="203.0.113.55", extra_headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdr = {"X-Real-IP": ip}
        if cookie:
            hdr["Cookie"] = cookie
        if extra_headers:
            hdr.update(extra_headers)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdr["Content-Type"] = "application/json"
        c.request(method, path, data, hdr)
        r = c.getresponse()
        raw = r.read()
        ck = r.getheader("Set-Cookie")
        c.close()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = raw
        return r.status, parsed, (ck.split(";", 1)[0] if ck else cookie)

    def wait_action(self, response, cookie, ip):
        st, d, _ = response
        self.assertEqual(st, 202, d)
        self.assertEqual(d["status"], "started")
        deadline = time.time() + 5
        while time.time() < deadline:
            with self.server.session_lock(self.server.get_session(cookie.split("=", 1)[1])):
                job = self.server.get_session(cookie.split("=", 1)[1])["action_jobs"][d["job"]]
                done = job["done"]
            if done:
                code, status, _ = self.req("POST", "/rag/api/action/status", {"job": d["job"]},
                                           cookie=cookie, ip=ip)
                self.assertEqual(code, 200, status)
                self.assertEqual(status["status"], "done")
                return status["code"], status["result"]
            time.sleep(0.01)
        self.fail("action did not finish")

    def login_admin(self, ip="203.0.113.55"):
        st, d, ck = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.assertEqual(st, 200, d)
        return ck

    def test_explore_hides_admin_sections_for_public(self):
        st, pub, _ = self.req("GET", "/rag/api/explore", ip="203.0.113.60")
        self.assertEqual(st, 200)
        self.assertFalse(pub["admin"])
        self.assertIn("public_corpora", pub)
        self.assertIn("lens", pub)
        self.assertNotIn("admin_reads", pub)
        self.assertNotIn("admin_actions", pub)

        ck = self.login_admin(ip="203.0.113.61")
        st, adm, _ = self.req("GET", "/rag/api/explore", cookie=ck, ip="203.0.113.61")
        self.assertEqual(st, 200)
        self.assertTrue(adm["admin"])
        self.assertIn("admin_reads", adm)
        self.assertIn("admin_actions", adm)
        ids = {a["id"] for a in adm["admin_actions"]}
        self.assertIn("service_reload", ids)
        self.assertIn("certbot_dry_run", ids)
        self.assertNotIn("trace_perf", ids)

    def test_non_admin_rejected_and_public_gets_no_proposals(self):
        st, d, _ = self.req("POST", "/rag/api/action", {"nonce": "fake"}, ip="203.0.113.62")
        self.assertEqual(st, 403)

        def fake_chat(messages, model, max_tokens, timeout=60):
            return 'Try reloading nginx.\n```actions\n[{"action_id":"service_reload","args":{"unit":"nginx.service"},"why":"test"}]\n```', {"total_tokens": 5}

        with patch.object(grok, "chat", side_effect=fake_chat):
            st, d, _ = self.req("POST", "/rag/api/ask", {"q": "nginx 502"}, ip="203.0.113.63")
            self.assertEqual(st, 200)
            self.assertNotIn("proposals", d)

    def test_nonce_single_use_expiry_and_followup_citation(self):
        ck = self.login_admin(ip="203.0.113.64")
        seen_prompts = []

        def fake_chat(messages, model, max_tokens, timeout=60):
            seen_prompts.append(messages[1]["content"])
            return (
                'Nginx may need a reload.\n```actions\n'
                '[{"action_id":"service_reload","args":{"unit":"nginx.service"},"why":"Reload nginx safely"},'
                ' {"action_id":"service_restart","args":{"unit":"mysql.service"},"why":"Disallowed"}]\n```',
                {"total_tokens": 10},
            )

        def fake_remote(action_id, args, session_hash="", **kwargs):
            return {
                "ok": True,
                "action_id": action_id,
                "cmd": "nginx -t ; systemctl reload nginx.service",
                "exit_code": 0,
                "duration_ms": 42,
                "ran_at": time.time(),
                "output": "$ nginx -t\nsyntax is ok\n$ systemctl reload nginx.service\nACTION_MARKER_OK",
            }

        with patch.object(grok, "chat", side_effect=fake_chat),                 patch.object(actions, "run_remote", side_effect=fake_remote),                 patch.object(self.server.live, "search", return_value=[]),                 patch.object(self.server.cmds, "sources_for", return_value=[]):
            st, d, _ = self.req("POST", "/rag/api/ask", {"q": "nginx 502"}, cookie=ck, ip="203.0.113.64")
            self.assertEqual(st, 200)
            # mysql proposal dropped; nginx proposal kept
            self.assertEqual(len(d["proposals"]), 1)
            prop = d["proposals"][0]
            self.assertEqual(prop["action_id"], "service_reload")
            self.assertNotIn("```actions", d["answer"])

            # Origin mismatch rejected (CSRF)
            st, _, _ = self.req(
                "POST", "/rag/api/action", {"nonce": prop["nonce"]}, cookie=ck, ip="203.0.113.64",
                extra_headers={"Origin": "https://evil.example"},
            )
            self.assertEqual(st, 403)

            # Valid run succeeds
            st, res, _ = self.req("POST", "/rag/api/action", {"nonce": prop["nonce"]}, cookie=ck, ip="203.0.113.64")
            self.assertEqual(st, 200, res)
            self.assertTrue(res["ok"])
            self.assertEqual(res["source"]["corpus"], "action")

            # Single-use: replaying the same nonce fails
            st, _, _ = self.req("POST", "/rag/api/action", {"nonce": prop["nonce"]}, cookie=ck, ip="203.0.113.64")
            self.assertEqual(st, 400)

            # Follow-up ask sees the action output as a citable source
            st, d2, _ = self.req("POST", "/rag/api/ask", {"q": "did the reload succeed?"}, cookie=ck, ip="203.0.113.64")
            self.assertEqual(st, 200)
            self.assertTrue(any("ACTION_MARKER_OK" in p for p in seen_prompts))
            self.assertTrue(any(s["corpus"] == "action" for s in d2["sources"]))

        # Expired nonce rejected
        sid = ck.split("=", 1)[1]
        s = self.server.get_session(sid)
        with self.server.session_lock(s):
            exp = self.server.mint_proposal(s, "certbot_dry_run", {}, "test", now=time.time() - 400)
        st, d_exp, _ = self.req("POST", "/rag/api/action", {"nonce": exp["nonce"]}, cookie=ck, ip="203.0.113.64")
        self.assertEqual(st, 400)
        self.assertIn("expired", d_exp["error"])

    def test_candidate_token_and_two_step_sigkill_and_certbot(self):
        ck = self.login_admin(ip="203.0.113.65")
        sid = ck.split("=", 1)[1]
        s = self.server.get_session(sid)

        def fake_remote(action_id, args, session_hash="", **kwargs):
            if action_id == "list_unit_procs":
                return {
                    "ok": True, "action_id": action_id, "cmd": "ps ...", "exit_code": 0,
                    "duration_ms": 10, "ran_at": time.time(), "output": "PID 4001 worker",
                    "candidates": [
                        {"pid": 4000, "ppid": 1, "ni": "0", "pcpu": "0.1", "rss": 1000, "comm": "main", "is_main": True, "start_time": 5000},
                        {"pid": 4001, "ppid": 4000, "ni": "0", "pcpu": "99.0", "rss": 5000, "comm": "worker", "is_main": False, "start_time": 5001},
                    ],
                }
            return {
                "ok": True, "action_id": action_id, "cmd": action_id, "exit_code": 0,
                "duration_ms": 12, "ran_at": time.time(), "output": "ok",
            }

        with patch.object(actions, "run_remote", side_effect=fake_remote):
            # 1. Run list_unit_procs to get candidate_token
            with self.server.session_lock(s):
                p_list = self.server.mint_proposal(s, "list_unit_procs", {"unit": "finalcut.service"}, "list")
            st, r_list, _ = self.req("POST", "/rag/api/action", {"nonce": p_list["nonce"]}, cookie=ck, ip="203.0.113.65")
            self.assertEqual(st, 200)
            tok = r_list["candidate_token"]

            # 2. PID not in token rejected; MainPID rejected; SIGKILL before SIGTERM rejected
            with self.server.session_lock(s):
                with self.assertRaises(actions.Rejected):
                    self.server.mint_proposal(s, "proc_renice", {"unit": "finalcut.service", "pid": 9999, "nice": 10, "candidate_token": tok})
                with self.assertRaises(actions.Rejected):
                    self.server.mint_proposal(s, "proc_term", {"unit": "finalcut.service", "pid": 4000, "candidate_token": tok})
                with self.assertRaises(actions.Rejected):
                    self.server.mint_proposal(s, "proc_kill", {"unit": "finalcut.service", "pid": 4001, "candidate_token": tok})
                p_term = self.server.mint_proposal(s, "proc_term", {"unit": "finalcut.service", "pid": 4001, "candidate_token": tok})

            # 3. Running SIGTERM returns a separate SIGKILL proposal with its own nonce
            st, r_term, _ = self.req("POST", "/rag/api/action", {"nonce": p_term["nonce"]}, cookie=ck, ip="203.0.113.65")
            self.assertEqual(st, 200)
            self.assertEqual(len(r_term["proposals"]), 1)
            p_kill = r_term["proposals"][0]
            self.assertEqual(p_kill["action_id"], "proc_kill")
            self.assertNotEqual(p_kill["nonce"], p_term["nonce"])

            # 4. Separate click executes SIGKILL
            st, r_kill, _ = self.req("POST", "/rag/api/action", {"nonce": p_kill["nonce"]}, cookie=ck, ip="203.0.113.65")
            self.assertEqual(st, 200)
            self.assertEqual(r_kill["action_id"], "proc_kill")

            # 5. Certbot renew blocked before dry run, offered after dry run
            with self.server.session_lock(s):
                with self.assertRaises(actions.Rejected):
                    self.server.mint_proposal(s, "certbot_renew", {})
                p_dry = self.server.mint_proposal(s, "certbot_dry_run", {})
            st, r_dry = self.wait_action(self.req("POST", "/rag/api/action", {"nonce": p_dry["nonce"]}, cookie=ck, ip="203.0.113.65"), ck, "203.0.113.65")
            self.assertEqual(st, 200)
            self.assertEqual(r_dry["proposals"][0]["action_id"], "certbot_renew")
            st, r_ren = self.wait_action(self.req("POST", "/rag/api/action", {"nonce": r_dry["proposals"][0]["nonce"]}, cookie=ck, ip="203.0.113.65"), ck, "203.0.113.65")
            self.assertEqual(st, 200)
            self.assertEqual(r_ren["action_id"], "certbot_renew")


    def test_unit_cooldown_and_session_rate_limit(self):
        ck = self.login_admin(ip="203.0.113.70")
        sid = ck.split("=", 1)[1]
        s = self.server.get_session(sid)

        def fake_remote(action_id, args, session_hash="", **kwargs):
            return {
                "ok": True, "action_id": action_id, "cmd": action_id,
                "exit_code": 0, "duration_ms": 5, "ran_at": time.time(), "output": "ok",
            }

        with patch.object(actions, "run_remote", side_effect=fake_remote):
            with self.server.session_lock(s):
                p1 = self.server.mint_proposal(s, "service_reload", {"unit": "nginx.service"}, "1")
                p2 = self.server.mint_proposal(s, "service_reload", {"unit": "nginx.service"}, "2")
            self.assertEqual(self.req("POST", "/rag/api/action", {"nonce": p1["nonce"]}, cookie=ck, ip="203.0.113.70")[0], 200)
            st, d, _ = self.req("POST", "/rag/api/action", {"nonce": p2["nonce"]}, cookie=ck, ip="203.0.113.70")
            self.assertEqual(st, 429)
            self.assertIn("cooldown", d["error"])

            # Per-session hourly rate limit (10/hr)
            with self.server.session_lock(s):
                s["action_times"] = [time.time()] * self.server.ACTION_MAX_PER_HOUR
                p3 = self.server.mint_proposal(s, "trace_sockets", {"unit": "nginx.service"}, "3")
            st, d, _ = self.req("POST", "/rag/api/action", {"nonce": p3["nonce"]}, cookie=ck, ip="203.0.113.70")
            self.assertEqual(st, 429)
            self.assertIn("rate limit", d["error"])


if __name__ == "__main__":
    unittest.main()
