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
import shlex
import socket
import struct
import subprocess
import time
from collections import Counter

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
NGINX_5XX_LINES = 25

# template id -> argument names it accepts
TEMPLATES = {
    "tls_expiry": (),
    "disk": (),
    "memory": (),
    "failed_units": (),
    "oom_kills": (),
    "nginx_5xx": (),
    "journal_unit": ("unit", "window"),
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
    if re.search(r"\b(24|twenty[- ]four)\s*(h|hr|hrs|hours?)\b|\b(today|yesterday|last day|past day|this day)\b", q):
        return "24h"
    return "1h"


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
    if re.search(r"\b5\d\d\b|\b5xx\b", q) and re.search(r"nginx|5xx|path|error|return|server|request|502|503|504|500", q):
        add("nginx_5xx")
    if re.search(r"\b(logs?|journal|journalctl|errors?|warnings?)\b", q):
        w = _window(q)
        for u in _units_in(q, units):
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
    """Run an argv list, never a shell. Returns (text, note)."""
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise Rejected("argv must be a list of strings")
    try:
        r = subprocess.run(argv, shell=False, capture_output=True, timeout=timeout,
                           env=live.subprocess_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return "", "timed out"
    except OSError as e:
        return "", f"could not run: {type(e).__name__}"
    out = r.stdout or b""
    if not out.strip() and r.stderr:
        out = r.stderr
    note = ""
    if len(out) > max_bytes:
        out = out[-max_bytes:] if tail else out[:max_bytes]
        note = "output truncated"
    if r.returncode != 0 and not note:
        note = f"exit status {r.returncode}"
    return out.decode("utf-8", "replace"), note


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

    def run(argv, tail=False, header=None):
        text, note = run_argv(argv, timeout, cap, tail=tail)
        cmds.append(display(argv))
        if note:
            notes.append(f"{display(argv)}: {note}")
        parts.append((f"$ {display(argv)}\n" if header is None else header) + text.strip())
        return text

    access = False
    if template == "tls_expiry":
        paths = cert_paths(ccfg["cert_glob"])
        for p in paths:
            text = run(["openssl", "x509", "-noout", "-enddate", "-subject", "-in", p])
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
    elif template == "nginx_5xx":
        path = cfg["nginx_access"]
        cmds.append(f"read tail of {path}; pick 5xx lines and count paths (Python)")
        raw = live.read_allowed(path, cfg["max_file_bytes"], tail=True) if path else None
        if raw is None:
            parts.append(f"could not read {path}")
        else:
            raw = live.last_lines(raw, cfg["tail_lines"])
            req = re.compile(r'"([A-Z]+) (\S+)[^"]*"\s+(5\d\d)\b')
            lines, paths = [], Counter()
            for line in raw.splitlines():
                m = req.search(line)
                if m:
                    lines.append(line)
                    paths[f"{m.group(3)} {m.group(1)} {m.group(2).split('?', 1)[0]}"] += 1
            body = [f"nginx access log tail: {len(lines)} responses with 5xx status"]
            if paths:
                body.append("top 5xx paths:")
                body += [f"  {n} {p}" for p, n in paths.most_common(10)]
            body.append(f"latest {min(len(lines), NGINX_5XX_LINES)} 5xx entries:")
            body += lines[-NGINX_5XX_LINES:]
            parts.append("\n".join(body))
            access = True
    elif template == "journal_unit":
        run(["journalctl", "-u", args["unit"], "--since", WINDOWS[args["window"]], "--no-pager"], tail=True)
    else:
        raise Rejected("unknown template")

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
