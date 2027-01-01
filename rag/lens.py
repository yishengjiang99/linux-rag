"""Five fixed Linux experiments. No visitor-supplied data, commands or production sources.

Imported lazily from the HTTP server on Linux. One producer is shared across
viewers. The only proc file used is the lab worker's own scheduling statistics.
"""

import array
import ctypes
import fcntl
import json
import mmap
import os
import resource
import select
import socket
import tempfile
import termios
import threading
import time
import zlib

PAGE = os.sysconf("SC_PAGE_SIZE")
INTERVAL = 0.65
BLOCK = bytes(512 * 1024)


def memory_lab():
    """A 256-page anonymous mapping. Only the residency bit comes from mincore."""
    mc = ctypes.CDLL(None, use_errno=True).mincore
    mc.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte))
    mc.restype = ctypes.c_int
    n = 256
    # Spread adjacent touches over the picture, while visiting every page once.
    order = [i * 73 % n for i in range(n)]
    vec = (ctypes.c_ubyte * n)()

    def faults():
        return resource.getrusage(resource.RUSAGE_THREAD).ru_minflt

    while True:
        with mmap.mmap(
            -1, n * PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=mmap.PROT_READ | mmap.PROT_WRITE
        ) as mem:
            addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
            if hasattr(mmap, "MADV_NOHUGEPAGE"):
                try:
                    mem.madvise(mmap.MADV_NOHUGEPAGE)
                except OSError:
                    pass
            old = "0" * n
            for step in range(25):
                touch = []
                op = "map"
                if 1 <= step <= 16:
                    touch, op = order[(step - 1) * 16 : step * 16], "touch"
                if step in (17, 18):
                    touch, op = order[:64], "again"
                if step in (19, 20):
                    op = "drop"
                    offset = (step - 19) * 64
                if 21 <= step <= 23:
                    op = "touch"
                    touch = list(range((step - 21) * 32, (step - 20) * 32))
                if step == 24:
                    op = "clear"
                before = faults()
                if op == "drop":
                    mem.madvise(mmap.MADV_DONTNEED, offset * PAGE, 64 * PAGE)
                elif op == "clear":
                    mem.madvise(mmap.MADV_DONTNEED)
                else:
                    for i in touch:
                        mem[i * PAGE] = 7
                delta = faults() - before
                if mc(addr, n * PAGE, vec):
                    raise OSError(ctypes.get_errno(), "mincore")
                bits = "".join("1" if b & 1 else "0" for b in vec)
                yield dict(
                    op=op, bits=bits, prev=old, minor=delta, touch=touch, offset=offset if op == "drop" else 0
                )
                old = bits


def unread(fd):
    n = array.array("i", [0])
    fcntl.ioctl(fd, termios.FIONREAD, n, True)
    return n[0]


def pipe_lab():
    while True:
        r, w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            with select.epoll() as lt, select.epoll() as et:
                lt.register(r, select.EPOLLIN)
                et.register(r, select.EPOLLIN | select.EPOLLET)
                cap = fcntl.fcntl(r, fcntl.F_GETPIPE_SZ)
                for action in (0, 2048, -1024, 0, 1, 0, -4096, -1, 4096, -1024, -1024, 0, -2048, 0):
                    code = "poll"
                    count = 0
                    try:
                        if action > 0:
                            count, code = os.write(w, b"x" * action), "write"
                        elif action < 0:
                            count, code = len(os.read(r, -action)), "read"
                    except BlockingIOError:
                        code = "eagain"
                    lt_n = len(lt.poll(0))
                    et_n = len(et.poll(0))
                    yield dict(
                        op=code, arg=abs(action), n=count, left=unread(r), capacity=cap, lt=lt_n, et=et_n
                    )
        finally:
            os.close(r)
            os.close(w)


TEMP_ROOT = None


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def sweep_dead_temp_roots():
    """Remove lens temp dirs left by processes that are no longer running."""
    base = tempfile.gettempdir()
    prefix = "kernel-lens-"
    try:
        names = os.listdir(base)
    except OSError:
        return
    for name in names:
        if not name.startswith(prefix):
            continue
        pid_text = name[len(prefix):].split("-", 1)[0]
        if not pid_text.isdigit():
            continue
        pid = int(pid_text)
        if pid == os.getpid() or _pid_alive(pid):
            continue
        path = os.path.join(base, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not os.path.isdir(path) or os.path.islink(path) or st.st_uid != os.getuid():
            continue
        saved = TEMP_ROOT
        try:
            globals()["TEMP_ROOT"] = path
            remove_private_temp_root()
        finally:
            globals()["TEMP_ROOT"] = saved


def private_temp_root():
    """A 0700 directory owned by this process. Only this process's files go here."""
    global TEMP_ROOT
    if TEMP_ROOT is None:
        sweep_dead_temp_roots()
        TEMP_ROOT = tempfile.mkdtemp(prefix=f"kernel-lens-{os.getpid()}-")
        os.chmod(TEMP_ROOT, 0o700)
    return TEMP_ROOT


def remove_private_temp_root():
    """Remove only the directory this process created, and only files inside it."""
    global TEMP_ROOT
    root = TEMP_ROOT
    if not root:
        return
    TEMP_ROOT = None
    try:
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            for name in filenames:
                try:
                    os.unlink(os.path.join(dirpath, name))
                except OSError:
                    pass
            for name in dirnames:
                try:
                    os.rmdir(os.path.join(dirpath, name))
                except OSError:
                    pass
        os.rmdir(root)
    except OSError:
        pass


def file_lab():
    while True:
        with tempfile.TemporaryDirectory(prefix="run-", dir=private_temp_root()) as folder:
            path = os.path.join(folder, "demo")
            with open(path, "xb") as out:
                out.write(b"LINUX KERNEL")
            fds = {}
            try:
                for op in (
                    "open",
                    "dup",
                    "independent",
                    "readA",
                    "readB",
                    "readC",
                    "seekB",
                    "readA",
                    "unlink",
                    "readC",
                    "closeA",
                    "readB",
                    "closeC",
                    "closeB",
                ):
                    result = ""
                    if op == "open":
                        fds["A"] = os.open(path, os.O_RDONLY)
                    elif op == "dup":
                        fds["B"] = os.dup(fds["A"])
                    elif op == "independent":
                        fds["C"] = os.open(path, os.O_RDONLY)
                    elif op.startswith("read"):
                        result = os.read(fds[op[-1]], 3).decode("ascii")
                    elif op == "seekB":
                        os.lseek(fds["B"], 0, os.SEEK_SET)
                    elif op == "unlink":
                        os.unlink(path)
                    elif op.startswith("close"):
                        os.close(fds.pop(op[-1]))
                    pos = {k: os.lseek(fd, 0, os.SEEK_CUR) for k, fd in fds.items()}
                    links = os.fstat(next(iter(fds.values()))).st_nlink if fds else None
                    yield dict(op=op, pos=pos, linked=os.path.exists(path), links=links, result=result)
            finally:
                for fd in fds.values():
                    os.close(fd)


TCP_STATES = [
    "UNKNOWN",
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT_1",
    "FIN_WAIT_2",
    "TIME_WAIT",
    "CLOSE",
    "CLOSE_WAIT",
    "LAST_ACK",
    "LISTEN",
    "CLOSING",
    "NEW_SYN_RECV",
]


def tcp_state(s):
    n = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    return TCP_STATES[n] if n < len(TCP_STATES) else str(n)


def tcp_lab():
    while True:
        with socket.socket() as listener, socket.socket() as a:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            a.settimeout(0.5)
            listener.settimeout(0.5)
            a.connect(listener.getsockname())
            b, peer = listener.accept()
            with b:
                if peer != a.getsockname():
                    raise OSError("unexpected peer")
                b.settimeout(0.5)
                for op in (
                    "connect",
                    "send",
                    "peek",
                    "recv",
                    "send",
                    "drain",
                    "finish",
                    "eof",
                    "reply",
                    "partial",
                    "read",
                    "last",
                    "ended",
                ):
                    amount = 0
                    if op == "send":
                        a.sendall(b"x" * 2048)
                        amount = 2048
                    elif op == "peek":
                        amount = len(b.recv(512, socket.MSG_PEEK))
                    elif op == "recv":
                        amount = len(b.recv(1024))
                    elif op == "drain":
                        amount = len(b.recv(8192))
                    elif op == "finish":
                        a.shutdown(socket.SHUT_WR)
                    elif op == "eof":
                        amount = len(b.recv(1))
                    elif op == "reply":
                        b.sendall(b"y" * 1024)
                        amount = 1024
                    elif op == "partial":
                        amount = len(a.recv(512))
                    elif op == "read":
                        amount = len(a.recv(4096))
                    elif op == "last":
                        b.shutdown(socket.SHUT_WR)
                    elif op == "ended":
                        amount = len(a.recv(1))
                    # Let the loopback ACK and FIN progress before taking the sample.
                    time.sleep(0.003)
                    yield dict(op=op, n=amount, a=tcp_state(a), b=tcp_state(b), qa=unread(a), qb=unread(b))


def sched_sample():
    try:
        with open("/proc/thread-self/schedstat") as f:
            return int(f.read().split()[1])
    except (OSError, IndexError, ValueError):
        return None


def job(core, gate, results, index, slot):
    pinned = None
    if core is not None:
        try:
            os.sched_setaffinity(0, {core})
            pinned = slot  # Relative CPU label only, never the host CPU number.
        except OSError:
            pass
    gate.wait(timeout=1)
    wait = sched_sample()
    start = time.monotonic_ns()
    cpu = time.thread_time_ns()
    marks = []
    # C work allows both workers to operate outside the Python interpreter.
    end = start
    while time.thread_time_ns() - cpu < 7_000_000 and len(marks) < 256:
        zlib.crc32(BLOCK)
        end = time.monotonic_ns()
        marks.append(end)
        if end - start > 80_000_000:
            break
    used = time.thread_time_ns() - cpu
    later = sched_sample()
    delay = None if wait is None or later is None else max(0, later - wait)
    results[index] = dict(
        core=pinned,
        start=start,
        end=end,
        cpu=round(used / 1e6, 3),
        wait=None if delay is None else round(delay / 1e6, 3),
        marks=marks,
    )


def scheduler_lab():
    try:
        available = sorted(os.sched_getaffinity(0))
    except OSError:
        available = [None]
    while True:
        for phase in ["one"] * 3 + ["same"] * 6 + (["split"] * 6 if len(available) > 1 else []):
            cores = [available[0]]
            if phase != "one":
                cores.append(available[1] if phase == "split" else available[0])
            gate = threading.Barrier(len(cores))
            results = [None] * len(cores)
            workers = [
                threading.Thread(target=job, args=(c, gate, results, i, int(c != cores[0])), daemon=True)
                for i, c in enumerate(cores)
            ]
            for t in workers:
                t.start()
            for t in workers:
                t.join(1.5)
            if not all(results):
                raise RuntimeError("worker did not complete")
            start = min(r["start"] for r in results)
            end = max(r["end"] for r in results)
            for r in results:
                r["marks"] = [round((m - start) / 1e6, 3) for m in r["marks"]]
                for k in ("start", "end"):
                    r[k] = round((r[k] - start) / 1e6, 3)
            yield dict(
                op=phase if all(r["core"] is not None for r in results) else "free",
                ms=round((end - start) / 1e6, 3),
                workers=results,
            )


FACTORIES = {"mem": memory_lab, "pipe": pipe_lab, "sched": scheduler_lab, "file": file_lab, "tcp": tcp_lab}


def samples():
    """Yield one public sample per tick. A missing facility affects just its own lab."""
    experiments = {}
    start = time.monotonic()
    seq = 0
    try:
        while True:
            frame = {"id": seq, "t": round(time.monotonic() - start, 3)}
            for name, factory in FACTORIES.items():
                try:
                    if name not in experiments:
                        experiments[name] = factory()
                    frame[name] = next(experiments[name])
                except Exception:
                    # OS messages can include paths. Only expose a constant.
                    frame[name] = {"error": "Unavailable"}
                    experiments.pop(name, None)
            yield frame
            seq += 1
    finally:
        for gen in experiments.values():
            gen.close()
        remove_private_temp_root()


HEARTBEAT = b": keep-alive\n\n"


class Feed:
    """Bounded fan-out with one latest value. A slow reader skips stale frames.

    No worker when idle. Join and final disconnect are serialized with the
    condition lock. The producer never holds this lock for experimental work.
    """

    def __init__(self, capacity=24, interval=INTERVAL, factory=samples):
        self.capacity = capacity
        self.interval = interval
        self.factory = factory
        self.condition = threading.Condition()
        self.readers = 0
        self.latest = None
        self.running = False

    def join(self):
        with self.condition:
            if self.readers >= self.capacity:
                return False
            if not self.running:
                self.running = True
                try:
                    threading.Thread(target=self._produce, name="kernel-lens", daemon=True).start()
                except RuntimeError:
                    self.running = False
                    return False
            self.readers += 1
            return True

    def leave(self):
        with self.condition:
            self.readers -= 1
            self.condition.notify_all()

    def _produce(self):
        gen = self.factory()
        try:
            for frame in gen:
                data = json.dumps(
                    {"page": PAGE, "interval": self.interval, "frame": frame}, separators=(",", ":")
                )
                with self.condition:
                    self.latest = ("data: " + data + "\n\n").encode()
                    self.condition.notify_all()
                    if self.condition.wait_for(lambda: self.readers == 0, timeout=self.interval):
                        # Mark idle before dropping the lock, so a new reader starts a new feed.
                        self.running = False
                        self.latest = None
                        return
        except Exception:
            with self.condition:
                self.running = False
                self.latest = None
                self.condition.notify_all()
        finally:
            gen.close()

    def wait(self, previous):
        """Return the next frame, a heartbeat comment, or None when the feed stopped."""
        with self.condition:
            if not self.condition.wait_for(
                lambda: self.latest is not previous or not self.running, timeout=4
            ):
                return HEARTBEAT if self.running else None
            if not self.running:
                return None
            return self.latest


feed = Feed()


if __name__ == "__main__":
    # Refresh the fallback locally with python3 -m rag.lens > samples/lens.json.
    from contextlib import closing

    print('{"info":' + json.dumps({"page": PAGE, "interval": INTERVAL}) + ', "frames":[')
    with closing(samples()) as stream:
        for i in range(25):
            if i:
                time.sleep(INTERVAL)
            print(json.dumps(next(stream), separators=(",", ":")), end=",\n" if i < 24 else "\n")
    print("]}")
