"""Unprivileged experiment, replay, and shared sampler tests. No indexes required."""
import json
import os
import sys
import threading
import unittest
from contextlib import closing
from itertools import islice
from pathlib import Path
from unittest.mock import patch

if sys.platform.startswith("linux"):
    from rag import lens


class ReplayTest(unittest.TestCase):
    def test_public_recording(self):
        p = Path(__file__).resolve().parents[1] / "samples" / "lens.json"
        body = json.loads(p.read_text())
        self.assertEqual(set(body["info"]), {"page", "interval"})
        self.assertEqual(len(body["frames"]), 25)
        for i, frame in enumerate(body["frames"]):
            self.assertEqual(set(frame), {"t", "id", "mem", "pipe", "sched", "tcp", "file"})
            self.assertEqual(frame["id"], i)
            self.assertEqual(len(frame["mem"]["bits"]), 256)
            self.assertIn(frame["pipe"]["lt"], (0, 1))
            self.assertIn(frame["tcp"]["a"], ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE"))
            for worker in frame["sched"]["workers"]:
                self.assertIn(worker["core"], (0, 1, None))
                self.assertEqual(set(worker), {"core", "start", "end", "cpu", "wait", "marks"})
            self.assertEqual(set(frame["file"]["pos"]) - {"A", "B", "C"}, set())
        for lab, op in (("mem", "again"), ("pipe", "read"), ("file", "unlink"),
                        ("tcp", "reply"), ("sched", "same")):
            self.assertIn(op, [f[lab]["op"] for f in body["frames"]])


@unittest.skipUnless(sys.platform.startswith("linux"), "native Linux experiments")
class LabTest(unittest.TestCase):
    def test_partial_read_preserves_level(self):
        with closing(lens.pipe_lab()) as g:
            empty, written, partial = islice(g, 3)
            self.assertEqual(empty["left"], 0)
            self.assertEqual((written["lt"], written["et"]), (1, 1))
            self.assertEqual((partial["left"], partial["lt"], partial["et"]), (1024, 1, 0))
            self.assertEqual(next(g)["left"], 1024)
            self.assertEqual(next(g)["left"], 1025)
            self.assertEqual([x["op"] for x in islice(g, 3)], ["poll", "read", "eagain"])

    def test_mapped_pages(self):
        with closing(lens.memory_lab()) as g:
            mapped, touched = islice(g, 2)
            self.assertEqual(len(mapped["bits"]), 256)
            self.assertEqual(touched["prev"], mapped["bits"])
            self.assertEqual(len(touched["touch"]), 16)
            self.assertTrue(all(touched["bits"][index] == "1" for index in touched["touch"]))
            self.assertEqual(list(islice(g, 23))[-1]["op"], "clear")

    def test_file_references(self):
        with closing(lens.file_lab()) as g:
            frames = list(islice(g, 14))
        self.assertEqual(frames[3]["pos"], {"A": 3, "B": 3, "C": 0})
        self.assertEqual(frames[6]["pos"], {"A": 0, "B": 0, "C": 3})
        self.assertFalse(frames[8]["linked"])
        self.assertEqual(frames[9]["links"], 0)
        self.assertEqual(frames[9]["result"], "UX ")
        self.assertEqual(frames[-1]["pos"], {})

    def test_tcp_half_close(self):
        with closing(lens.tcp_lab()) as g:
            frames = list(islice(g, 13))
        self.assertEqual(frames[2]["op"], "peek")
        self.assertEqual(frames[2]["qb"], 2048)
        self.assertEqual(frames[7]["n"], 0)
        self.assertEqual(frames[8]["op"], "reply")
        self.assertEqual(frames[9]["n"] + frames[10]["n"], 1024)

    def test_cpu_labels_and_bounds(self):
        with closing(lens.scheduler_lab()) as g:
            first, _, _, paired = islice(g, 4)
        self.assertEqual(len(first["workers"]), 1)
        self.assertEqual(len(paired["workers"]), 2)
        for worker in paired["workers"]:
            self.assertIn(worker["core"], (0, None))
            self.assertLessEqual(len(worker["marks"]), 256)
            self.assertEqual(sorted(worker["marks"]), worker["marks"])

    def test_failure_is_local_and_does_not_return_exception_detail(self):
        def unavailable():
            raise PermissionError("host-private-marker")
        with patch.dict(lens.FACTORIES, {"bad": unavailable, "ok": lambda: (n for n in (1, 2))}, clear=True):
            with closing(lens.samples()) as g:
                for i in (1, 2):
                    frame = next(g)
                    self.assertEqual(frame["ok"], i)
                    self.assertEqual(frame["bad"], {"error": "Unavailable"})
                    self.assertNotIn("host-private-marker", json.dumps(frame))

    def test_single_producer_bounded_readers_and_idle_cleanup(self):
        starts = []
        closed = threading.Event()

        def sample():
            starts.append(1)
            try:
                while True:
                    yield {"id": 5}
            finally:
                closed.set()

        feed = lens.Feed(capacity=2, interval=10, factory=sample)
        self.assertTrue(feed.join())
        self.assertTrue(feed.join())
        self.assertFalse(feed.join())
        self.assertIn(b'data: ', feed.wait(None))
        self.assertIs(feed.wait(None), feed.wait(None))
        self.assertEqual(starts, [1])
        feed.leave()
        self.assertFalse(closed.is_set())
        feed.leave()
        self.assertTrue(closed.wait(2))
        self.assertFalse(feed.running)
        self.assertIsNone(feed.latest)
        closed.clear()
        self.assertTrue(feed.join())
        self.assertIn(b'data: ', feed.wait(None))
        self.assertEqual(starts, [1, 1])
        feed.leave()
        self.assertTrue(closed.wait(2))


@unittest.skipUnless(sys.platform.startswith("linux"), "native Linux experiments")
class TempAndHeartbeatTest(unittest.TestCase):
    def test_private_temp_dir_is_removed_when_samples_close(self):
        with closing(lens.samples()) as stream:
            next(stream)
            root = lens.TEMP_ROOT
            self.assertIsNotNone(root)
            self.assertTrue(os.path.isdir(root))
            self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)
            self.assertIn(f"kernel-lens-{os.getpid()}-", os.path.basename(root))
        self.assertFalse(os.path.exists(root))
        self.assertIsNone(lens.TEMP_ROOT)

    def test_heartbeat_when_no_new_frame(self):
        feed = lens.Feed(capacity=1, interval=30, factory=lambda: (x for x in [{"id": 1}]))
        self.assertTrue(feed.join())
        first = feed.wait(None)
        self.assertTrue(first.startswith(b"data: "))
        self.assertEqual(feed.wait(first), lens.HEARTBEAT)
        feed.leave()
