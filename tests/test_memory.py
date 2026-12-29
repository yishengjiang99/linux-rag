import json
import os
import tempfile
import threading
import time
import unittest
import unittest.mock

from rag.index import write_db

if "rag.server" not in __import__("sys").modules:
    DATA = tempfile.mkdtemp()
    write_db(f"{DATA}/man.db", [("pipe(2) DESCRIPTION", "man2/pipe.2", "", "pipe2 creates a pipe with O_CLOEXEC flags")])
    write_db(f"{DATA}/prod.db", [("nginx error log", "/var/log/nginx/error.log", "L1-1", "upstream prematurely closed 502 SECRETPRODLINE")])
    os.environ.update(RAG_DATA=DATA, RAG_ADMIN_PASSWORD="correct-horse-battery", RAG_PER_IP_DAILY="3",
                      RAG_GLOBAL_DAILY="100", RAG_REQ_PER_MIN="1000", XAI_API_KEY="test")

from rag import grok, memory, server  # noqa: E402


class MemoryTest(unittest.TestCase):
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
        import http.client, json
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

    def setUp(self):
        self.calls = []
        self.mode = {}
        self._orig = grok.chat
        grok.chat = self.fake

    def tearDown(self):
        grok.chat = self._orig

    def fake(self, messages, model, max_tokens, timeout=60):
        system = messages[0]["content"]
        user = messages[1]["content"]
        kind = "answer"
        if system.startswith("Rewrite"):
            kind = "rewrite"
        elif system.startswith("Update a short"):
            kind = "distill"
        self.calls.append({"kind": kind, "user": user, "system": system, "max_tokens": max_tokens})
        if kind == "rewrite":
            if self.mode.get("rewrite_error"):
                raise RuntimeError("rewrite failed")
            return self.mode.get("rewrite", "ALSA audio C code Linux"), {"total_tokens": 3}
        if kind == "distill":
            return self.mode.get("distill", "distilled summary"), {"total_tokens": 4}
        return self.mode.get("answer", "ALSA answer about audio [1]"), {"total_tokens": 5}

    def ask(self, q, cookie=None, ip="198.51.100.80"):
        return self.req("POST", "/rag/api/ask", {"q": q}, cookie=cookie, ip=ip)

    def session_of(self, cookie):
        sid = cookie.split("=", 1)[1]
        return server.sessions[sid]

    def wait_idle(self, s, timeout=2):
        end = time.time() + timeout
        while time.time() < end:
            with server.session_lock(s):
                if not s["distilling"] and not s["pending"]:
                    return
            time.sleep(0.01)
        self.fail("distill did not finish")

    def test_first_turn_skips_extra_calls(self):
        st, d, ck, _ = self.ask("c code on audio in linux", ip="198.51.100.81")
        self.assertEqual(st, 200, d)
        self.assertNotIn("search_query", d)
        self.assertEqual([c["kind"] for c in self.calls], ["answer"])

    def test_followup_rewrites_and_prompt_has_history(self):
        ip = "198.51.100.82"
        st, d, ck, _ = self.ask("c code on audio in linux", ip=ip)
        self.assertEqual(st, 200, d)
        st, d, ck, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertEqual(d["search_query"], "ALSA audio C code Linux")
        kinds = [c["kind"] for c in self.calls]
        self.assertEqual(kinds, ["answer", "rewrite", "answer"])
        self.assertEqual(self.calls[1]["max_tokens"], 80)
        prompt = self.calls[-1]["user"]
        self.assertIn("Conversation so far:", prompt)
        self.assertIn("c code on audio in linux", prompt)
        self.assertIn("ALSA answer about audio", prompt)
        self.assertIn("Question: more details", prompt)
        self.assertIn("Use the conversation history only to resolve what the user means", self.calls[-1]["system"])

    def test_rewrite_falls_back_on_error(self):
        ip = "198.51.100.83"
        _, _, ck, _ = self.ask("c code on audio in linux", ip=ip)
        self.mode["rewrite_error"] = True
        st, d, ck, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertNotIn("search_query", d)
        self.assertIn("Question: more details", self.calls[-1]["user"])

    def test_long_standalone_question_skips_rewrite(self):
        ip = "198.51.100.84"
        _, _, ck, _ = self.ask("c code on audio in linux", ip=ip)
        q = "which syscall creates a pipe between two processes and sets the close on exec flag"
        self.assertTrue(memory.clearly_standalone(q))
        st, d, ck, _ = self.ask(q, cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertNotIn("rewrite", [c["kind"] for c in self.calls])
        self.assertNotIn("search_query", d)

    def test_recent_limited_to_two_and_summary_capped(self):
        ip = "198.51.100.85"
        self.mode["distill"] = "S" * 2000
        _, _, ck, _ = self.ask("first question about pipes", ip=ip)
        _, _, ck, _ = self.ask("second question about pipes", cookie=ck, ip=ip)
        _, _, ck, _ = self.ask("third question about pipes", cookie=ck, ip=ip)
        s = self.session_of(ck)
        self.wait_idle(s)
        self.assertLessEqual(len(s["recent"]), 2)
        self.assertEqual([t["q"] for t in s["recent"]], ["second question about pipes", "third question about pipes"])
        self.assertEqual(len(s["summary"]), memory.SUMMARY_CAP)
        self.assertTrue(any(c["kind"] == "distill" and c["max_tokens"] == 250 for c in self.calls))

    def test_reset_clears_history(self):
        ip = "198.51.100.86"
        _, _, ck, _ = self.ask("c code on audio in linux", ip=ip)
        s = self.session_of(ck)
        self.assertTrue(s["recent"])
        st, d, _, _ = self.req("POST", "/rag/api/chat/reset", {}, cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertEqual(s["recent"], [])
        self.assertEqual(s["summary"], "")
        self.calls.clear()
        st, d, ck, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertEqual([c["kind"] for c in self.calls], ["answer"])
        self.assertNotIn("Conversation so far:", self.calls[-1]["user"])

    def test_admin_turns_dropped_on_logout(self):
        ip = "198.51.100.87"
        st, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.assertEqual(st, 200)
        self.mode["answer"] = "ADMIN_SECRET_ANSWER about nginx"
        _, _, ck, _ = self.ask("why is nginx returning 502", cookie=ck, ip=ip)
        s = self.session_of(ck)
        self.assertTrue(s["recent"][0]["admin"])
        st, _, _, _ = self.req("POST", "/rag/api/logout", {}, cookie=ck, ip=ip)
        self.assertEqual(st, 200)
        self.assertEqual(s["recent"], [])
        self.assertFalse(s["summary_admin"])
        self.calls.clear()
        self.mode["answer"] = "public answer"
        st, d, ck, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        joined = "\n".join(c["user"] for c in self.calls)
        self.assertNotIn("ADMIN_SECRET_ANSWER", joined)
        self.assertNotIn("why is nginx returning 502", joined)

    def test_admin_summary_reset_when_status_is_public(self):
        ip = "198.51.100.88"
        _, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.mode["answer"] = "ADMIN_SECRET_ANSWER"
        self.mode["distill"] = "ADMIN_SECRET_SUMMARY"
        for q in ("admin one pipes", "admin two pipes", "admin three pipes"):
            _, _, ck, _ = self.ask(q, cookie=ck, ip=ip)
        s = self.session_of(ck)
        self.wait_idle(s)
        self.assertTrue(s["summary_admin"])
        self.assertIn("ADMIN_SECRET_SUMMARY", s["summary"])
        s["admin"] = False  # session expired or server no longer treats it as admin
        st, d, _, _ = self.req("GET", "/rag/api/status", cookie=ck, ip=ip)
        self.assertEqual(st, 200)
        self.assertFalse(d["admin"])
        self.assertEqual(s["summary"], "")
        self.assertEqual(s["recent"], [])
        self.calls.clear()
        self.mode["answer"] = "public"
        self.ask("more details", cookie=ck, ip=ip)
        joined = "\n".join(c["user"] for c in self.calls)
        self.assertNotIn("ADMIN_SECRET", joined)


    def interrupt_answer(self, action, cookie, ip):
        original = grok.chat

        def interrupted(messages, model, max_tokens, timeout=60):
            result = original(messages, model, max_tokens, timeout=timeout)
            system = messages[0]["content"]
            if not system.startswith("Rewrite") and not system.startswith("Update a short"):
                grok.chat = original
                st, d, _, _ = self.req("POST", "/rag/api/" + action, {}, cookie=cookie, ip=ip)
                self.assertEqual(st, 200, d)
            return result

        grok.chat = interrupted

    def test_logout_during_followup_drops_admin_derived_answer(self):
        ip = "198.51.100.89"
        _, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.mode["answer"] = "ADMIN_SECRET_FIRST"
        self.assertEqual(self.ask("admin question about pipes", cookie=ck, ip=ip)[0], 200)

        self.mode["answer"] = "ADMIN_SECRET_FOLLOWUP"
        self.mode["rewrite"] = "pipe with flags ADMIN_SECRET_QUERY"
        with unittest.mock.patch.object(server.index, "search", return_value=[
            {"corpus": "man", "path": "man2/pipe.2", "loc": "", "title": "pipe(2)",
             "body": "pipe2 creates a pipe", "score": -1}
        ]):
            self.interrupt_answer("logout", ck, ip)
            st, d, _, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 409, d)
        self.assertIn("ADMIN_SECRET_FIRST", self.calls[-1]["user"])
        self.assertNotIn("answer", d)
        self.assertNotIn("search_query", d)
        s = self.session_of(ck)
        self.assertFalse(s["admin"])
        self.assertEqual(s["recent"], [])
        self.assertEqual(s["pending"], [])
        self.assertEqual(s["summary"], "")

        self.calls.clear()
        self.mode["answer"] = "public answer"
        st, d, _, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertNotIn("ADMIN_SECRET", json.dumps(self.calls))

    def test_logout_during_first_admin_answer_then_login_drops_answer(self):
        ip = "198.51.100.90"
        _, _, ck, _ = self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"}, ip=ip)
        self.mode["answer"] = "ADMIN_SECRET_FIRST"
        original = grok.chat

        def interrupted(messages, model, max_tokens, timeout=60):
            result = original(messages, model, max_tokens, timeout=timeout)
            self.assertEqual(self.req("POST", "/rag/api/logout", {}, cookie=ck, ip=ip)[0], 200)
            self.assertEqual(self.req("POST", "/rag/api/login", {"password": "correct-horse-battery"},
                                      cookie=ck, ip=ip)[0], 200)
            return result

        grok.chat = interrupted
        st, d, _, _ = self.ask("admin question about pipes", cookie=ck, ip=ip)
        self.assertEqual(st, 409, d)
        self.assertNotIn("ADMIN_SECRET", json.dumps(d))
        self.assertEqual(self.session_of(ck)["recent"], [])

    def test_reset_during_answer_does_not_restore_history(self):
        ip = "198.51.100.91"
        _, _, ck, _ = self.ask("c code on audio in linux", ip=ip)
        self.mode["answer"] = "OLD_CONVERSATION_ANSWER"
        self.interrupt_answer("chat/reset", ck, ip)
        st, d, _, _ = self.ask("more details", cookie=ck, ip=ip)
        self.assertEqual(st, 409, d)
        self.assertNotIn("answer", d)
        s = self.session_of(ck)
        self.assertEqual(s["recent"], [])
        self.assertEqual(s["pending"], [])
        self.assertEqual(s["summary"], "")

        self.calls.clear()
        self.mode["answer"] = "new answer"
        st, d, _, _ = self.ask("new question", cookie=ck, ip=ip)
        self.assertEqual(st, 200, d)
        self.assertNotIn("OLD_CONVERSATION_ANSWER", json.dumps(self.calls))
        self.assertNotIn("Conversation so far:", self.calls[-1]["user"])

if __name__ == "__main__":
    unittest.main()
