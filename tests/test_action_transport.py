"""End-to-end action tests over a temporary Unix socket. No system actions run."""
from contextlib import ExitStack
import copy
import hashlib
import hmac
import json
import os
import signal
import socket
import sys
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rag import actions
from tests import test_actions


class ActionTransportTest(unittest.TestCase):
    counter = 0

    @classmethod
    def setUpClass(cls):
        cls.base = type("TransportHTTP", (test_actions.ActionsServerTest,), {})
        cls.base.setUpClass()

    @classmethod
    def tearDownClass(cls):
        cls.base.tearDownClass()

    def setUp(self):
        self.http = self.base()
        self.http.setUp()
        self.server = self.base.server
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = self.stack.enter_context(tempfile.TemporaryDirectory(prefix="rag-", dir="/tmp"))
        self.root = root
        self.sock_path = os.path.join(root, "h.sock")
        self.key_path = os.path.join(root, "action.key")
        self.key = b"test-only-action-key-" + b"x" * 32
        Path(self.key_path).write_bytes(self.key + b"\n")
        self.stack.enter_context(patch.object(actions, "ACTION_KEY", self.key_path))
        self.stack.enter_context(patch.dict(os.environ, {
            "RAG_LIVE_SOCKET": self.sock_path,
            "RAG_ACTION_LOG": os.path.join(root, "actions.log"),
        }))
        self.requests = []
        self.errors = []
        self.drop = False
        self.listener = None
        self.thread = None
        self.calls = []
        self.main_pid = 4000
        self.child_pid = 4001
        self.starts = {4000: 5000, 4001: 5001}
        self.stack.enter_context(patch.object(
            actions, "unit_cgroup_pids",
            side_effect=lambda unit, cgroup_root=None: (self.main_pid, [self.main_pid, self.child_pid])))

        def start_time(pid):
            return self.starts[pid]
        self.real_start = actions.process_start_time
        self.start_patch = self.stack.enter_context(patch.object(actions, "process_start_time", side_effect=start_time))

        def run(argv, timeout=15, max_bytes=65536):
            self.calls.append(argv)
            if argv[0] == "ps":
                return 0, (f"{self.main_pid} 1 0 0.1 1000 main\n"
                           f"{self.child_pid} {self.main_pid} 0 1.0 1000 worker\n"), ""
            if argv[:2] == ["nginx", "-t"] or argv[:2] == ["systemctl", "reload"]:
                return 0, "ok", ""
            raise AssertionError(f"unexpected command: {argv}")
        self.stack.enter_context(patch.object(actions, "run_argv", side_effect=run))
        self.addCleanup(self.stop_helper)
        ActionTransportTest.counter += 1
        self.ip = f"198.51.100.{180 + ActionTransportTest.counter}"
        self.ck = self.http.login_admin(ip=self.ip)
        self.s = self.server.get_session(self.ck.split("=", 1)[1])

    def start_helper(self):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.sock_path)
        listener.listen(4)
        listener.settimeout(0.05)
        self.listener = listener
        self.stopping = threading.Event()

        def loop():
            while not self.stopping.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.settimeout(2)
                        data = b""
                        while b"\n" not in data:
                            chunk = conn.recv(2048)
                            if not chunk:
                                break
                            data += chunk
                        self.assertTrue(data.startswith(b"ACTION "))
                        self.assertLessEqual(len(data), 2048)
                        payload = data[len(b"ACTION "):].split(b"\n", 1)[0]
                        self.requests.append(json.loads(payload))
                        if self.drop:
                            continue
                        result = actions.handle_request(payload.decode())
                        raw = json.dumps(result).encode()
                        conn.sendall(struct.pack("!I", len(raw)) + raw)
                    except Exception as e:
                        self.errors.append(repr(e))
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop_helper(self):
        if self.listener:
            self.stopping.set()
            self.thread.join(3)
            self.listener.close()
            self.listener = None
            os.unlink(self.sock_path)
        if self.errors:
            errors, self.errors = self.errors[:], []
            self.fail(str(errors))

    def mint(self, action, args):
        with self.server.session_lock(self.s):
            p = self.server.mint_proposal(self.s, action, args, "test")
        return p["nonce"]

    def post(self, nonce):
        st, d, _ = self.http.req("POST", "/rag/api/action", {"nonce": nonce},
                                 cookie=self.ck, ip=self.ip)
        return st, d

    def test_confirmed_action_over_unix_socket_and_retry_when_unreachable(self):
        nonce = self.mint("service_reload", {"unit": "nginx.service"})
        entry = dict(self.s["action_nonces"][nonce])

        st, d = self.post(nonce)
        self.assertEqual(st, 503, d)
        self.assertTrue(d["retryable"])
        self.assertIn("unreachable", d["error"])
        self.assertIn(nonce, self.s["action_nonces"])
        self.assertEqual(self.s.get("action_times", []), [])
        self.assertNotIn("nginx.service", self.server.unit_cooldowns)
        self.assertEqual(self.calls, [])

        self.start_helper()
        st, d = self.post(nonce)
        self.assertEqual(st, 200, d)
        self.assertEqual(self.calls, [["nginx", "-t"], ["systemctl", "reload", "nginx.service"]])
        req = self.requests[0]
        self.assertEqual(req["action_id"], "service_reload")
        self.assertEqual(req["args"], {"unit": "nginx.service"})
        self.assertEqual(req["nonce"], nonce)
        self.assertEqual(req["expiry"], entry["expires_at"])
        self.assertIsInstance(req["issued_at"], int)
        self.assertEqual(req["issued_at"], entry["issued_at"])
        signed = json.dumps({"action": req["action_id"], "args": req["args"],
                             "nonce": nonce, "expiry": req["expiry"], "issued_at": req["issued_at"]},
                            sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(req["hmac"], hmac.new(self.key, signed, hashlib.sha256).hexdigest())
        self.assertNotIn(nonce, self.s["action_nonces"])
        self.assertEqual(self.post(nonce)[0], 400)
        replay = actions.handle_request(json.dumps(req))
        self.assertFalse(replay["ok"])
        self.assertIn("already used", replay["error"])
        self.assertEqual(len(self.calls), 2)

    def test_direct_run_remote_uses_environment_socket(self):
        self.start_helper()
        r = actions.run_remote("service_reload", {"unit": "nginx.service"},
                               nonce="direct-nonce-1", expiry=time.time() + 300, issued_at=int(time.time() * 1000))
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(self.requests), 1)

    def test_lost_response_consumes_nonce(self):
        self.start_helper()
        self.drop = True
        nonce = self.mint("service_reload", {"unit": "nginx.service"})
        st, d = self.post(nonce)
        self.assertEqual(st, 502, d)
        self.assertIn("audit log", d["error"])
        self.assertNotIn(nonce, self.s["action_nonces"])
        self.assertEqual(self.post(nonce)[0], 400)
        self.assertEqual(len(self.requests), 1)

    def test_missing_key_keeps_nonce(self):
        self.start_helper()
        nonce = self.mint("service_reload", {"unit": "nginx.service"})
        with patch.object(actions, "ACTION_KEY", os.path.join(self.root, "missing")):
            st, d = self.post(nonce)
        self.assertEqual(st, 503, d)
        self.assertTrue(d["retryable"])
        self.assertEqual(self.requests, [])
        self.assertEqual(self.post(nonce)[0], 200)

    def signed(self, action="service_reload", args=None, nonce="signed-nonce-1", expiry=None, issued_at=None):
        args = {"unit": "nginx.service"} if args is None else args
        expiry = time.time() + 300 if expiry is None else expiry
        issued_at = int(time.time() * 1000) if issued_at is None else issued_at
        return {"action_id": action, "args": args, "nonce": nonce, "expiry": expiry,
                "issued_at": issued_at,
                "hmac": actions._action_mac(action, args, nonce, expiry, issued_at)}

    def test_helper_rejects_unsigned_tampered_expired_and_replayed_requests(self):
        good = self.signed()
        bad = [{"action_id": "service_reload", "args": {"unit": "nginx.service"}}]
        for field, value in (
            ("action_id", "service_restart"),
            ("args", {"unit": "linux-rag.service"}),
            ("nonce", "another-nonce"),
            ("expiry", good["expiry"] + 1),
            ("issued_at", good["issued_at"] + 1),
            ("hmac", "0" * 64),
            ("hmac", "\u00e9" * 64),
            ("expiry", float("inf")),
        ):
            req = copy.deepcopy(good)
            req[field] = value
            bad.append(req)
        bad.append(self.signed(nonce="expired-nonce", expiry=time.time() - 1))
        for req in bad:
            with self.subTest(req=req):
                res = actions.handle_request(json.dumps(req))
                self.assertFalse(res["ok"], res)
        self.assertEqual(self.calls, [])
        self.assertTrue(actions.handle_request(json.dumps(good))["ok"])
        self.assertFalse(actions.handle_request(json.dumps(good))["ok"])
        self.assertEqual(len(self.calls), 2)

    def test_helper_nonce_store_is_bounded_and_prunes_expired(self):
        now = time.time()
        self.stack.enter_context(patch.object(actions, "HELPER_STARTED_MS", int((now - 300) * 1000)))
        with patch.object(actions, "MAX_USED_NONCES", 1):
            first = self.signed(nonce="first-nonce", expiry=now + 10)
            second = self.signed(nonce="second-nonce", expiry=now + 30)
            actions.verify_request(first, clock=lambda: now)
            with self.assertRaisesRegex(actions.Rejected, "too many"):
                actions.verify_request(second, clock=lambda: now)
            actions.verify_request(second, clock=lambda: now + 11)

    def test_helper_restart_rejects_previously_issued_nonces(self):
        self.start_helper()
        nonce = self.mint("service_reload", {"unit": "nginx.service"})
        self.assertEqual(self.post(nonce)[0], 200)
        used = self.requests[-1]
        pending = self.mint("service_restart", {"unit": "nginx.service"})

        # A restarted helper has no memory of previously used nonces.
        restarted = self.s["action_nonces"][pending]["issued_at"] + 1
        while int(time.time() * 1000) < restarted:
            time.sleep(0.001)
        with patch.object(actions, "HELPER_STARTED_MS", restarted), patch.dict(actions._used_nonces, clear=True):
            res = actions.handle_request(json.dumps(used))
            self.assertFalse(res["ok"])
            self.assertIn("helper restarted", res["error"])
            with self.server.unit_cooldowns_lock:
                self.server.unit_cooldowns.clear()
            st, d = self.post(pending)
            self.assertEqual(st, 400, d)
            self.assertIn("helper restarted", d["error"])
            self.assertEqual(len(self.calls), 2)

            fresh = self.mint("service_reload", {"unit": "nginx.service"})
            with self.server.unit_cooldowns_lock:
                self.server.unit_cooldowns.clear()
            st, d = self.post(fresh)
            self.assertEqual(st, 200, d)
            self.assertEqual(len(self.calls), 4)

    def test_issue_time_relative_to_helper_start(self):
        start = 1_800_000_000_500
        with patch.object(actions, "HELPER_STARTED_MS", start):
            clock = lambda: start / 1000 + 18
            for i, offset in enumerate((0, 1, 499, 999)):
                issued = start + offset
                req = self.signed(nonce=f"after-start-{i}", issued_at=issued, expiry=issued / 1000 + 300)
                actions.verify_request(req, clock=clock)
            for i, offset in enumerate((-1, -1000, -10000)):
                issued = start + offset
                req = self.signed(nonce=f"before-start-{i}", issued_at=issued, expiry=issued / 1000 + 300)
                with self.assertRaisesRegex(actions.Rejected, "helper restarted"):
                    actions.verify_request(req, clock=clock)

    def test_helper_module_entry_point_accepts_first_action(self):
        code = '''
import builtins, runpy, sys
real_import = builtins.__import__
def tracking_import(name, globals=None, locals=None, fromlist=(), level=0):
    module = real_import(name, globals, locals, fromlist, level)
    if "rag.actions" in sys.modules:
        sys.modules["rag.actions"].run_argv = lambda *a, **kw: (0, "ok", "")
    return module
builtins.__import__ = tracking_import
sys.argv = ["rag.live", "--serve", sys.argv[1]]
runpy.run_module("rag.live", run_name="__main__")
'''
        env = dict(os.environ, CREDENTIALS_DIRECTORY=self.root)
        p = subprocess.Popen([sys.executable, "-c", code, self.sock_path],
                             cwd=Path(__file__).resolve().parent.parent, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            self.assertIn("linux-rag live helper", p.stdout.readline())
            for i in range(2):
                now = time.time()
                result = actions.run_remote("service_reload", {"unit": "nginx.service"},
                                            nonce=f"entry-point-{i}", expiry=now + 300,
                                            issued_at=int(now * 1000))
                self.assertTrue(result["ok"], result)
        finally:
            p.terminate()
            p.wait(timeout=5)
            p.stdout.close()

    def test_certbot_returns_immediately_and_polls_private_result(self):
        release = threading.Event()
        entered = threading.Event()
        calls = []

        def run(argv, timeout=15, max_bytes=65536):
            calls.append((argv, timeout))
            entered.set()
            if not release.wait(5):
                raise AssertionError("test did not release certbot")
            return 0, "simulated success", ""

        self.start_helper()
        with patch.object(actions, "run_argv", side_effect=run):
            try:
                nonce = self.mint("certbot_dry_run", {})
                response = self.http.req("POST", "/rag/api/action", {"nonce": nonce},
                                         cookie=self.ck, ip=self.ip)
                st, initial, _ = response
                self.assertEqual(st, 202, initial)
                self.assertEqual(initial["status"], "started")
                self.assertTrue(entered.wait(2))
                job = initial["job"]

                st, status, _ = self.http.req("POST", "/rag/api/action/status", {"job": job},
                                              cookie=self.ck, ip=self.ip)
                self.assertEqual((st, status), (200, {"status": "running"}))
                self.assertEqual(self.http.req("POST", "/rag/api/action/status", {"job": job},
                                               ip=self.ip)[0], 403)
                other = self.http.login_admin(ip="198.51.100.240")
                self.assertEqual(self.http.req("POST", "/rag/api/action/status", {"job": job},
                                               cookie=other, ip=self.ip)[0], 404)
                self.assertEqual(self.post(nonce)[0], 400)

                duplicate = self.mint("certbot_dry_run", {})
                st, blocked = self.post(duplicate)
                self.assertEqual(st, 503, blocked)
                self.assertTrue(blocked["retryable"])
            finally:
                release.set()
            st, dry = self.http.wait_action(response, self.ck, self.ip)
            self.assertEqual(st, 200, dry)
            self.assertEqual(dry["proposals"][0]["action_id"], "certbot_renew")
            self.assertEqual(self.s["action_sources"][-1]["corpus"], "action")

            response = self.http.req("POST", "/rag/api/action",
                                     {"nonce": dry["proposals"][0]["nonce"]},
                                     cookie=self.ck, ip=self.ip)
            st, renew = self.http.wait_action(response, self.ck, self.ip)
            self.assertEqual(st, 200, renew)
            self.assertEqual(renew["action_id"], "certbot_renew")

        self.assertEqual(len(calls), 2)
        for argv, timeout in calls:
            self.assertIn("RuntimeMaxSec=300", argv)
            self.assertIn("TimeoutStartSec=300", argv)
            self.assertGreater(timeout, 300)
        self.assertGreater(actions.CERTBOT_SOCKET_TIMEOUT, actions.CERTBOT_PROCESS_TIMEOUT)

    def test_async_certbot_unreachable_helper_allows_retry(self):
        nonce = self.mint("certbot_dry_run", {})
        response = self.http.req("POST", "/rag/api/action", {"nonce": nonce},
                                 cookie=self.ck, ip=self.ip)
        st, d = self.http.wait_action(response, self.ck, self.ip)
        self.assertEqual(st, 503, d)
        self.assertTrue(d["retryable"])
        self.assertIn(nonce, self.s["action_nonces"])

        self.start_helper()
        response = self.http.req("POST", "/rag/api/action", {"nonce": nonce},
                                 cookie=self.ck, ip=self.ip)
        with patch.object(actions, "run_argv", return_value=(0, "ok", "")):
            st, d = self.http.wait_action(response, self.ck, self.ip)
        self.assertEqual(st, 200, d)

    def test_process_identity_is_signed_and_checked_over_socket(self):
        self.start_helper()
        st, listed = self.post(self.mint("list_unit_procs", {"unit": "finalcut.service"}))
        self.assertEqual(st, 200, listed)
        tok = listed["candidate_token"]
        self.assertEqual(self.s["candidate_tokens"][tok]["start_times"][4001], 5001)
        args = {"unit": "finalcut.service", "pid": 4001, "candidate_token": tok}

        with self.assertRaises(actions.Rejected):
            self.mint("proc_term", dict(args, start_time=9999))

        nonce = self.mint("proc_renice", dict(args, nice=5))
        with patch.object(actions.os, "pidfd_open",
                          side_effect=lambda pid: os.open(os.devnull, os.O_RDONLY)), \
                patch.object(actions.os, "setpriority") as priority, \
                patch.object(actions.signal, "pidfd_send_signal") as send:
            self.starts[4001] = 9001
            st, d = self.post(nonce)
            self.assertEqual(st, 400, d)
            self.assertIn("changed", d["error"])
            self.assertEqual(self.requests[-1]["args"]["start_time"], 5001)
            priority.assert_not_called()

            self.starts[4001] = 5001
            st, d = self.post(self.mint("proc_renice", dict(args, nice=5)))
            self.assertEqual(st, 200, d)
            priority.assert_called_once_with(os.PRIO_PROCESS, 4001, 5)

            st, d = self.post(self.mint("proc_term", args))
            self.assertEqual(st, 200, d)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args[1], signal.SIGTERM)

            tampered = copy.deepcopy(self.requests[-1])
            tampered["nonce"] = "tampered-nonce"
            tampered["args"]["start_time"] = 9001
            self.assertFalse(actions.handle_request(json.dumps(tampered))["ok"])

            self.starts[4001] = 9001
            kill = d["proposals"][0]
            st, result = self.post(kill["nonce"])
            self.assertEqual(st, 400, result)
            self.assertEqual(send.call_count, 1)

    @unittest.skipUnless(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                         "pidfd unavailable")
    def test_real_pidfd_signals_only_the_test_child(self):
        child = subprocess.Popen(["sleep", "30"])
        try:
            self.main_pid = 4000
            self.child_pid = child.pid
            self.start_patch.side_effect = self.real_start
            start = self.real_start(child.pid)
            with self.assertRaisesRegex(actions.Rejected, "changed"):
                actions.execute("proc_term", {"unit": "finalcut.service", "pid": child.pid},
                                start_time=start + 1, log_path=os.path.join(self.root, "actions.log"))
            self.assertIsNone(child.poll())
            r = actions.execute("proc_term", {"unit": "finalcut.service", "pid": child.pid},
                                start_time=start, log_path=os.path.join(self.root, "actions.log"))
            self.assertTrue(r["ok"], r)
            self.assertEqual(child.wait(timeout=5), -signal.SIGTERM)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
