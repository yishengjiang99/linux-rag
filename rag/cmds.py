"""Read-only command templates that become "cmd" sources for admin asks.

A question is matched to template ids by keywords. The model never writes a
command: it only sees the output. Each template builds a fixed argv list, and
arguments (journal unit, time window) must come from a fixed set. Commands run
only inside the root live helper, with a timeout, an output cap, MYSQL_*
stripped from the environment, and the usual redaction.
"""
import glob
import json
import os
import re
import selectors
import signal
import shlex
import socket
import struct
import stat
import subprocess
import time
from collections import Counter, deque
from datetime import datetime, timedelta, timezone

from rag import live
from rag.redact import path_allowed, redact

CMD_TIMEOUT = 5
CMD_MAX_BYTES = 65536
MAX_RUNS = 4
CERT_GLOB = "/etc/letsencrypt/live/*/fullchain.pem"
CERT_ROOT = "/etc/letsencrypt/"
MAX_CERTS = 40
WINDOWS = {"15m": "15 minutes ago", "1h": "1 hour ago", "6h": "6 hours ago", "24h": "24 hours ago"}
OOM_SINCE = "7 days ago"
OOM_RE = re.compile(r"out of memory|oom-kill|oom_reaper|killed process", re.I)
UNIT_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")
ACCESS_TOP = 20
ACCESS_LATEST = 20
ACCESS_SCAN_BYTES = 32_000_000
TLS_TOTAL_TIMEOUT = 15
WINDOW_SECONDS = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}

# template id -> argument names it accepts
TEMPLATES = {
    "tls_expiry": (),
    "disk": (),
    "memory": (),
    "failed_units": (),
    "oom_kills": (),
    "nginx_access": ("status", "window"),
    "nginx_5xx": ("status", "window"),  # alias, defaults to 5xx
    "journal_unit": ("unit", "window"),
    "action_log": ("window",),
}


class Rejected(ValueError):
    pass


def cmd_settings(env=None):
    e = os.environ if env is None else env

    def gi(name, default):
        try:
            v = int(e.get(name) or default)
            return v if v > 0 else default
        except ValueError:
            return default

    return {
        "timeout": gi("RAG_CMD_TIMEOUT", CMD_TIMEOUT),
        "max_bytes": gi("RAG_CMD_MAX_BYTES", CMD_MAX_BYTES),
        "cert_glob": e.get("RAG_CERT_GLOB") or CERT_GLOB,
    }


def allowed_units(cfg=None):
    cfg = cfg or live.settings()
    return [u for u in cfg["journal_units"] if UNIT_RE.fullmatch(u)]


def validate(template, args, units=None):
    """Return normalized args, or raise Rejected. Only allowlisted ids and values pass."""
    if not isinstance(template, str) or template not in TEMPLATES:
        raise Rejected("unknown template")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise Rejected("args must be an object")
    names = TEMPLATES[template]
    if set(args) - set(names):
        raise Rejected("unexpected argument")
    if not names:
        return {}
    if template == "action_log":
        window = args.get("window", "24h")
        if not isinstance(window, str) or window not in WINDOWS:
            raise Rejected("window not allowed")
        return {"window": window}
    if template in ("nginx_access", "nginx_5xx"):
        status = args.get("status", "5xx" if template == "nginx_5xx" else "4xx")
        window = args.get("window", "1h")
        if not isinstance(status, str) or not (
                status in ("4xx", "5xx", "all") or re.fullmatch(r"[45][0-9]{2}", status)):
            raise Rejected("status not allowed")
        if template == "nginx_5xx" and not status.startswith("5"):
            raise Rejected("status not allowed")
        if not isinstance(window, str) or window not in WINDOWS:
            raise Rejected("window not allowed")
        return {"status": status, "window": window}
    units = allowed_units() if units is None else units
    unit, window = args.get("unit"), args.get("window", "1h")
    if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit) or unit not in units:
        raise Rejected("unit not allowed")
    if not isinstance(window, str) or window not in WINDOWS:
        raise Rejected("window not allowed")
    return {"unit": unit, "window": window}


# ---- intent matching (keywords only, no model call) ----

def _window(q):
    if re.search(r"\b(15|fifteen)\s*(m|min|mins|minutes?)\b", q):
        return "15m"
    if re.search(r"\b(6|six)\s*(h|hr|hrs|hours?)\b", q):
        return "6h"
    if re.search(r"\b(24|twenty[- ]four)[\s-]*(h|hr|hrs|hours?)\b"
                 r"|\b(today|yesterday|daily)\b"
                 r"|\b(last|past|previous|this|one|1)\s+day\b|\b1d\b", q):
        return "24h"
    return "1h"


def _access_picks(q):
    w = _window(q)
    codes = list(dict.fromkeys(re.findall(r"\b[45](?:[0-9]{2}|xx)(?=s?\b)", q)))
    web = bool(re.search(r"\b(nginx|httpd|apache2?|access[ _-]?logs?|access\.log)\b", q))
    statuses = []
    for c in ("4", "5"):
        group = [x for x in codes if x.startswith(c)]
        if len(group) == 1:
            statuses.append(group[0])
        elif group:
            statuses.append(c + "xx")
    if re.search(r"\b(client[- ](side[- ])?errors?|not found)\b", q) \
            and not any(c.startswith("4") for c in statuses):
        statuses.append("4xx")
    if re.search(r"\b(server[- ](side[- ])?errors?|bad gateway|service unavailable|gateway time[- ]?out)\b", q) \
            and not any(c.startswith("5") for c in statuses):
        statuses.append("5xx")
    if not statuses and (
            (web and re.search(r"\b(uris?|paths?|urls?|endpoints?|status codes?)\b", q))
            or re.search(r"\baccess[ _-]?logs?\b|\baccess\.log\b", q)):
        # "top URIs" and general access-log questions count every status
        statuses.append("all")
    return [("nginx_access", {"status": c, "window": w}) for c in statuses]


def _units_in(q, units):
    found = []
    for u in units:
        base = u[:-8] if u.endswith(".service") else u
        if re.search(r"(?<![\w-])" + re.escape(base.lower()) + r"(?:\.service)?(?![\w-])", q):
            found.append(u)
    return found


def match(question, units=None):
    """Map a question to [(template, args)]. Empty if no intent matches."""
    q = (question or "").lower()
    units = allowed_units() if units is None else units
    picks = []

    def add(t, a=None):
        if t not in [p[0] for p in picks] or t == "journal_unit":
            picks.append((t, a or {}))

    if re.search(r"\b(tls|ssl|certs?|certificates?|letsencrypt|https)\b", q) and \
            re.search(r"expir|renew|valid|until|when|days? left", q):
        add("tls_expiry")
    elif re.search(r"\bcert(ificate)?s?\b.*\bexpir", q):
        add("tls_expiry")
    if re.search(r"\b(disk|disks|inode|inodes|df|filesystems?|storage)\b|\bspace (left|free)\b|\bfree space\b", q):
        add("disk")
    if re.search(r"\b(memory|ram|swap)\b|\bfree -m\b", q) and not re.search(r"out of memory|oom", q):
        add("memory")
    if re.search(r"\bfail(ed|ing|ures?)?\b", q) and re.search(r"\b(services?|units?|systemd|daemons?)\b", q) \
            or "systemctl --failed" in q:
        add("failed_units")
    if re.search(r"\boom\b|out[- ]of[- ]memory|oom[- ]kill", q):
        add("oom_kills")
    if re.search(r"\b(actions?|audit[ _-]?log)\b", q) and re.search(
            r"\b(ran|run|executed|today|recent|history|log|last|past|yesterday|what)\b", q):
        add("action_log", {"window": _window(q)})
    access = _access_picks(q)
    picks.extend(access)
    # questions about requests go to the access log; the unit journal only has service messages
    about_access = bool(access) or bool(re.search(
        r"\b(access[ _-]?logs?|access\.log|uris?|urls?|status codes?)\b", q))
    if not about_access and re.search(r"\b(logs?|journal|journalctl|errors?|warnings?)\b", q):
        w = _window(q)
        jq = re.sub(r"\b(httpd|apache2?)\b", "nginx", q)
        for u in _units_in(jq, units):
            add("journal_unit", {"unit": u, "window": w})
    return picks[:MAX_RUNS]


# ---- execution (helper side) ----

MAX_LINE = 1000


def redact_lines(text, access_log=False):
    """Redact line by line. Some redaction rules are slow on very long unbroken lines,
    so longer lines are cut first."""
    lines = []
    for line in text.split("\n"):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE] + " [line truncated]"
        lines.append(line)
    return redact("\n".join(lines), access_log=access_log)


def run_argv(argv, timeout, max_bytes, tail=False):
    """Run an argv list, never a shell. Keep at most max_bytes while reading.
    Returns (text, note)."""
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise Rejected("argv must be a list of strings")
    try:
        p = subprocess.Popen(argv, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=live.subprocess_env(), stdin=subprocess.DEVNULL,
                             start_new_session=True)
    except OSError as e:
        return "", f"could not run: {type(e).__name__}"

    def kill():
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    out, err = bytearray(), bytearray()
    truncated = False
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ, "out")
            sel.register(p.stderr, selectors.EVENT_READ, "err")
            stop = False
            while sel.get_map() and not stop:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in sel.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    buf = out if key.data == "out" else err
                    buf += chunk
                    if len(buf) > max_bytes:
                        if key.data == "out":
                            truncated = True
                            if tail:
                                del buf[:len(buf) - max_bytes]
                            else:
                                del buf[max_bytes:]
                                stop = True
                        else:
                            # stderr is only a fallback when stdout is empty
                            del buf[max_bytes:]
                            if not out and not tail:
                                truncated = True
                                stop = True
        if stop:
            kill()
            p.wait()
        else:
            remaining = max(0, deadline - time.monotonic())
            p.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        kill()
        p.wait()
        return "", "timed out"
    except OSError as e:
        kill()
        p.wait()
        return "", f"could not run: {type(e).__name__}"
    finally:
        p.stdout.close()
        p.stderr.close()
    data = bytes(out)
    if not data.strip() and err:
        data = bytes(err)
    note = "output truncated" if truncated else ""
    if p.returncode != 0 and not note:
        note = f"exit status {p.returncode}"
    return data.decode("utf-8", "replace"), note


_ACCESS_ENTRY = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]\s]+ [^\]\s]+)\] "([^"]*)" (\d{3})(?:\s|$)')
_TS = re.compile(r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})")
_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def _parse_time(value, cache):
    if value in cache:
        return cache[value]
    ts = None
    m = _TS.fullmatch(value)
    if m:
        try:
            d, mon, y, hh, mm, ss = m.group(1, 2, 3, 4, 5, 6)
            offset = timedelta(hours=int(m.group(8)), minutes=int(m.group(9)))
            if m.group(7) == "-":
                offset = -offset
            ts = datetime(int(y), _MONTHS[mon.lower()], int(d), int(hh), int(mm), int(ss),
                          tzinfo=timezone(offset)).timestamp()
        except (ValueError, KeyError):
            ts = None
    if len(cache) >= 10000:
        cache.clear()
    cache[value] = ts
    return ts


def _open_log(path):
    """Open a regular log file, applying the same denylist as live reads."""
    if not path or path.endswith(".gz"):
        return None
    if live.forbidden_env_file(path) or not path_allowed(path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        try:
            real = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            real = path
        if live.forbidden_env_file(real) or (real != path and not path_allowed(real)) \
                or not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        return os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        return None


def _exists_log(path):
    f = _open_log(path)
    if f is None:
        return False
    f.close()
    return True


def _read_log(path, max_scan, deadline, notes):
    """Yield lines from at most the last max_scan bytes of a log file."""
    f = _open_log(path)
    if f is None:
        return
    with f:
        size = os.fstat(f.fileno()).st_size
        if size > max_scan:
            f.seek(size - max_scan)
            skipped = f.readline(65536)
            notes.append(f"{path}: only the last {max_scan} bytes were read; counts may be incomplete")
            remaining = max_scan - len(skipped)
        else:
            remaining = size
        n = 0
        while remaining > 0:
            if n % 1000 == 0 and time.monotonic() > deadline:
                notes.append(f"{path}: parsing stopped at the time limit; counts may be incomplete")
                return
            n += 1
            raw = f.readline(min(65536, remaining))
            if not raw:
                break
            remaining -= len(raw)
            yield raw.decode("utf-8", "replace").rstrip("\r\n")


def _starts_before(path, cutoff):
    """True if the file's first timestamped entry is at or before cutoff."""
    f = _open_log(path)
    if f is None:
        return False
    with f:
        for _ in range(100):
            raw = f.readline(65536)
            if not raw:
                break
            m = _ACCESS_ENTRY.match(raw.decode("utf-8", "replace"))
            if m:
                ts = _parse_time(m.group(2), {})
                if ts is not None:
                    return ts <= cutoff
    return False


def access_report(path, status, window, now, timeout, cap):
    """Summarize access-log entries matching status inside the window.
    Returns (display text, redacted output)."""
    cutoff = now - WINDOW_SECONDS[window]
    deadline = time.monotonic() + timeout
    files = [path] if path else []
    if path and not _starts_before(path, cutoff) and _exists_log(path + ".1"):
        files.insert(0, path + ".1")
    shown = (f"read {', '.join(files)}; summarize {status} responses "
             f"since {WINDOWS[window]} (Python)")
    readable = [p for p in files if _exists_log(p)]
    if not readable:
        return shown, f"could not read {path}"

    notes = []
    counts, paths = Counter(), Counter()
    latest = deque(maxlen=ACCESS_LATEST)
    cache = {}
    total = matched = 0
    for p in readable:
        for line in _read_log(p, ACCESS_SCAN_BYTES, deadline, notes):
            m = _ACCESS_ENTRY.match(line)
            if not m:
                continue
            ts = _parse_time(m.group(2), cache)
            if ts is None or ts < cutoff or ts > now:
                continue
            total += 1
            code = m.group(4)
            if status != "all":
                if status.endswith("xx"):
                    if code[0] != status[0]:
                        continue
                elif code != status:
                    continue
            parts = m.group(3).split()
            if len(parts) >= 2 and re.fullmatch(r"[A-Z]+", parts[0]):
                method, target = parts[0], parts[1]
            else:
                method, target = "", parts[0] if parts else "-"
            target = target.split("?", 1)[0].split("#", 1)[0][:300]
            matched += 1
            counts[code] += 1
            paths[target] += 1
            latest.append(f"[{m.group(2)}] {m.group(1)[:64]} "
                          + (f"{method} " if method else "") + f"{target} {code}")

    top = sorted(paths.items(), key=lambda kv: (-kv[1], kv[0]))[:ACCESS_TOP]
    body = [f"nginx access log, since {WINDOWS[window]}: {matched} {status} responses out of {total} requests"]
    if counts:
        body.append("status breakdown: " + ", ".join(f"{c}={n}" for c, n in sorted(counts.items())))
    if top:
        body.append(f"top {len(top)} paths:")
        body += [f"  {n} {p}" for p, n in top]
    body.append(f"latest {len(latest)} matching entries (newest first):")
    body += list(reversed(latest))
    body += notes

    text = redact_lines("\n".join(body))
    if len(text.encode()) > cap:
        suffix = "\n(output truncated)"
        room = max(0, cap - len(suffix))
        data = text.encode()[:room]
        cut = data.rfind(b"\n")
        text = (data[:cut] if cut > 0 else b"").decode("utf-8", "replace")
        text = (text + suffix) if cap >= len(suffix) else ""
        if not text:
            text = suffix.strip()[:cap]
    return shown, text


def path_is_cert_ok(real):
    # path_allowed denies all .pem and /letsencrypt on purpose; here only globbed fullchain files
    # are read, by openssl, which prints dates and subject only.
    return not live.forbidden_env_file(real)


def cert_paths(pattern=CERT_GLOB):
    out = []
    for p in sorted(glob.glob(pattern))[:MAX_CERTS]:
        real = os.path.realpath(p)
        base = os.path.basename(real)
        # fullchain only: never hand openssl a private key, even through a symlink
        if os.path.basename(p) != "fullchain.pem" or not (base.startswith("fullchain") and base.endswith(".pem")):
            continue
        if "privkey" in real or not path_is_cert_ok(real):
            continue
        if not os.path.isfile(real):
            continue
        out.append(p)
    return out


def display(argv):
    return " ".join(shlex.quote(a) for a in argv)


def execute(template, args, cfg=None, ccfg=None, clock=time.time):
    """Validate, run, redact. Returns a result dict or raises Rejected."""
    cfg = cfg or live.settings()
    ccfg = ccfg or cmd_settings()
    args = validate(template, args, allowed_units(cfg))
    timeout, cap = ccfg["timeout"], ccfg["max_bytes"]
    ran_at = clock()
    cmds, parts, notes = [], [], []

    def run(argv, tail=False, header=None, limit=None):
        text, note = run_argv(argv, timeout if limit is None else limit, cap, tail=tail)
        cmds.append(display(argv))
        if note:
            notes.append(f"{display(argv)}: {note}")
        parts.append((f"$ {display(argv)}\n" if header is None else header) + text.strip())
        return text

    access = False
    if template == "tls_expiry":
        paths = cert_paths(ccfg["cert_glob"])
        deadline = time.monotonic() + TLS_TOTAL_TIMEOUT
        for i, p in enumerate(paths):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                notes.append(f"certificate check stopped after {TLS_TOTAL_TIMEOUT} s; "
                             f"{len(paths) - i} certificates skipped")
                break
            run(["openssl", "x509", "-noout", "-enddate", "-subject", "-in", p],
                limit=min(timeout, remaining))
        if not paths:
            cmds.append("openssl x509 -noout -enddate -subject -in " + ccfg["cert_glob"])
            parts.append("no certificates found at " + ccfg["cert_glob"])
    elif template == "disk":
        run(["df", "-h"])
        run(["df", "-i"])
    elif template == "memory":
        run(["free", "-m"])
    elif template == "failed_units":
        run(["systemctl", "--failed", "--no-pager"])
    elif template == "oom_kills":
        argv = ["journalctl", "-k", "--since", OOM_SINCE, "--no-pager", "-o", "short-iso"]
        text = run(argv, tail=True)
        hits = [l for l in text.splitlines() if OOM_RE.search(l)]
        parts[-1] = (f"$ {display(argv)}\n(filtered in Python for OOM lines, since {OOM_SINCE})\n"
                     + ("\n".join(hits[-60:]) if hits else "no OOM kill lines found"))
    elif template in ("nginx_access", "nginx_5xx"):
        shown, text = access_report(cfg["nginx_access"], args["status"], args["window"],
                                    ran_at, timeout, cap)
        cmds.append(shown)
        parts.append(text)
    elif template == "action_log":
        from rag import actions
        text = actions.read_audit_log(window_seconds=WINDOW_SECONDS[args["window"]], clock=clock)
        cmds.append(f"action_log --since {args['window']}")
        parts.append(text)
    elif template == "journal_unit":
        run(["journalctl", "-u", args["unit"], "--since", WINDOWS[args["window"]], "--no-pager",
                "-n", "500"], tail=True)
    else:
        raise Rejected("unknown template")

    if template in ("nginx_access", "nginx_5xx"):
        # already redacted; truncation keeps the summary at the top
        return {"template": template, "args": args, "cmd": redact(" ; ".join(cmds)),
                "ran_at": ran_at, "output": parts[0]}
    output = "\n\n".join(parts)
    if len(output.encode()) > cap:
        output = output.encode()[-cap:].decode("utf-8", "replace")
        notes.append("output truncated")
    output = redact_lines(output, access_log=access)
    if notes:
        output += "\n(" + "; ".join(notes) + ")"
    return {"template": template, "args": args, "cmd": " ; ".join(cmds), "ran_at": ran_at, "output": output}


def handle_request(payload, cfg=None, ccfg=None):
    """Helper side: payload is the JSON after 'CMD '. Returns a JSON-able dict."""
    try:
        req = json.loads(payload)
        runs = req["runs"]
        if not isinstance(runs, list) or len(runs) > MAX_RUNS:
            raise Rejected("bad runs")
    except (ValueError, KeyError, TypeError):
        return {"results": [], "error": "bad request"}
    results = []
    for r in runs:
        try:
            if not isinstance(r, dict):
                raise Rejected("bad run")
            results.append(execute(r.get("template"), r.get("args"), cfg=cfg, ccfg=ccfg))
        except Rejected as e:
            results.append({"rejected": str(e)})
        except Exception as e:
            print(f"cmd error: {type(e).__name__}", flush=True)
            results.append({"rejected": "command failed"})
    return {"results": results}


# ---- client side (HTTP server, admin asks only) ----

def call_socket(path, runs, timeout=30):
    msg = b"CMD " + json.dumps({"runs": runs}, separators=(",", ":")).encode() + b"\n"
    if len(msg) > 2048:
        raise ValueError("cmd request too large")
    data = b""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(path)
        s.sendall(msg)
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise ConnectionError("live socket closed")
            hdr += chunk
        n = struct.unpack("!I", hdr)[0]
        if n > CMD_MAX_BYTES * MAX_RUNS * 2 + 65536:
            raise ValueError("cmd payload too large")
        while len(data) < n:
            chunk = s.recv(min(65536, n - len(data)))
            if not chunk:
                raise ConnectionError("live socket closed")
            data += chunk
    return json.loads(data.decode()).get("results", [])


def sources_for(question, runner=None):
    """Admin only. Match intents, run them in the helper, return cmd hits."""
    picks = match(question)
    if not picks:
        return []
    runs = [{"template": t, "args": a} for t, a in picks]
    if runner is not None:
        results = runner(runs)
    else:
        sock = os.environ.get("RAG_LIVE_SOCKET", "")
        if not sock:
            return []
        results = call_socket(sock, runs)
    hits = []
    for r in results:
        if not isinstance(r, dict) or "rejected" in r or not r.get("output"):
            continue
        hits.append({
            "title": "cmd " + r.get("template", ""),
            "path": r.get("cmd", ""),
            "loc": "",
            "body": r["output"],
            "score": 0,
            "corpus": "cmd",
            "ran_at": r.get("ran_at"),
        })
    return hits
