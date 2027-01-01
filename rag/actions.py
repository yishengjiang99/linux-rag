"""Allowlisted, admin-confirmed kernel & service actions.

Grok can propose actions from ACTIONS with typed arguments. Nothing executes
until the admin clicks Run in the UI (backed by a single-use, session-bound
nonce). Every action is validated on the HTTP server and validated again inside
the root live helper before executing with argv only (no shell), timeouts,
output caps, redaction, and an append-only audit log.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import selectors
import shlex
import signal
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime, timezone

from rag import live
from rag.redact import redact

ALLOWED_UNITS = (
    "nginx.service",
    "linux-rag.service",
    "finalcut.service",
    "gbk-composer.service",
)
RELOAD_UNITS = ("nginx.service",)

ACTION_MAX_BYTES = 65536
ACTION_DEFAULT_TIMEOUT = 15
TRACE_MAX_SECONDS = 10
CERTBOT_DRY_RUN_WINDOW = 600   # 10 minutes
ACTION_NONCE_TTL = 300
PROC_TERM_WINDOW = 300         # 5 minutes
ACTION_LOG_DEFAULT = "/var/log/linux-rag/actions.log"
CGROUP_ROOT = "/sys/fs/cgroup"
PROC_ROOT = "/proc"
ACTION_KEY = (os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "action.key")
              if os.environ.get("CREDENTIALS_DIRECTORY") else "/etc/linux-rag/action.key")
PROCESS_ACTIONS = ("proc_renice", "proc_term", "proc_kill")
MAX_USED_NONCES = 4096
_used_nonces = {}
MAX_TRACE_PIDS = 8
MAX_PROPOSALS = 3
CERTBOT_LIMIT = 300
CERTBOT_PROCESS_TIMEOUT = 310
CERTBOT_SOCKET_TIMEOUT = 330
HELPER_STARTED_MS = int(time.time() * 1000)

# Helper-side state (also enforced on the HTTP server)
_state_lock = threading.Lock()
_last_certbot_dry_run = 0.0
_recent_proc_terms = {}  # (unit, pid) -> monotonic/epoch timestamp


class Rejected(ValueError):
    pass


class NotDelivered(RuntimeError):
    """The request was not sent to the helper, so its nonce can be reused."""


def process_start_time(pid):
    """Read field 22 of /proc/<pid>/stat. The command name may contain spaces or parentheses."""
    with open(os.path.join(PROC_ROOT, str(pid), "stat"), encoding="utf-8", errors="replace") as f:
        text = f.read()
    _, sep, rest = text.rpartition(")")
    fields = rest.split()
    if not sep or len(fields) <= 19:
        raise OSError("invalid process stat")
    try:
        return int(fields[19])
    except ValueError:
        raise OSError("invalid process stat") from None


def _action_mac(action_id, args, nonce, expiry, issued_at):
    try:
        with open(ACTION_KEY, "rb") as f:
            key = f.read(1024).strip()
    except OSError:
        raise NotDelivered("action signing key is unavailable") from None
    if len(key) < 32:
        raise NotDelivered("action signing key is invalid")
    payload = json.dumps(
        {"action": action_id, "args": args, "nonce": nonce, "expiry": expiry, "issued_at": issued_at},
        sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_request(req, clock=time.time):
    """Verify the web server's signature, expiry and single-use nonce."""
    nonce, expiry, mac = req.get("nonce"), req.get("expiry"), req.get("hmac")
    issued_at = req.get("issued_at")
    if isinstance(issued_at, bool) or not isinstance(issued_at, int):
        raise Rejected("missing or invalid action issue time")
    if not isinstance(nonce, str) or not (8 <= len(nonce) <= 128):
        raise Rejected("missing or invalid action nonce")
    if isinstance(expiry, bool) or not isinstance(expiry, (int, float)):
        raise Rejected("missing or invalid action expiry")
    if not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac):
        raise Rejected("missing or invalid action signature")
    try:
        expected = _action_mac(req.get("action_id"), req.get("args"), nonce, expiry, issued_at)
    except NotDelivered as e:
        raise Rejected(str(e)) from None
    except (TypeError, ValueError):
        raise Rejected("bad request") from None
    if not hmac.compare_digest(expected, mac):
        raise Rejected("invalid action signature")
    now = clock()
    if now > expiry:
        raise Rejected("action confirmation expired")
    # Both values are wall-clock milliseconds. A restart clears used nonces.
    if issued_at < HELPER_STARTED_MS:
        raise Rejected("action helper restarted; request a new action confirmation")
    with _state_lock:
        for k in [k for k, exp in _used_nonces.items() if now > exp]:
            del _used_nonces[k]
        if nonce in _used_nonces:
            raise Rejected("action nonce already used")
        if len(_used_nonces) >= MAX_USED_NONCES:
            raise Rejected("too many recent actions; try again later")
        _used_nonces[nonce] = expiry


ACTIONS = {
    "service_reload": {
        "id": "service_reload",
        "title": "Reload service",
        "description": "Validate config (nginx -t for nginx) and gracefully reload an allowlisted unit.",
        "risk": "medium",
        "args": {
            "unit": {"type": "enum", "values": list(RELOAD_UNITS), "required": True},
        },
        "examples": [
            "Reload nginx safely after checking its configuration.",
            "Test nginx config and reload nginx.service.",
        ],
    },
    "service_restart": {
        "id": "service_restart",
        "title": "Restart service",
        "description": "Restart an allowlisted systemd service (runs nginx -t first for nginx; never mysql or linux-rag-live).",
        "risk": "high",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
        },
        "examples": [
            "Restart finalcut.service because it is returning 502.",
            "Restart gbk-composer.service.",
            "Check nginx config and restart nginx.service.",
        ],
    },
    "trace_strace": {
        "id": "trace_strace",
        "title": "Trace syscalls (summary)",
        "description": "Run strace -c -f (syscall counts and times only, never argument strings) on an allowlisted unit for up to 10 s.",
        "risk": "low",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
            "seconds": {"type": "int", "min": 1, "max": TRACE_MAX_SECONDS, "default": 5},
        },
        "examples": [
            "Trace nginx syscalls for 5 seconds to see where it spends time.",
            "Run a 5s strace summary on finalcut.service.",
        ],
    },
    "trace_sockets": {
        "id": "trace_sockets",
        "title": "Inspect service TCP sockets",
        "description": "Run ss -tanp filtered strictly to PIDs inside an allowlisted unit's cgroup.",
        "risk": "low",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
        },
        "examples": [
            "Show active TCP sockets owned by nginx.service.",
            "Check TCP connections for gbk-composer.service.",
        ],
    },
    "list_unit_procs": {
        "id": "list_unit_procs",
        "title": "List unit processes",
        "description": "List PIDs, CPU%, RSS, nice value, and command inside an allowlisted unit's cgroup and issue a candidate token.",
        "risk": "low",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
        },
        "examples": [
            "List processes inside finalcut.service to check for a runaway worker.",
            "Show CPU and memory per process in nginx.service.",
        ],
    },
    "proc_renice": {
        "id": "proc_renice",
        "title": "Renice process",
        "description": "Lower scheduling priority (nice 0..19) of a process from a recent candidate list inside an allowlisted unit's cgroup.",
        "risk": "medium",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
            "pid": {"type": "pid", "required": True},
            "nice": {"type": "int", "min": 0, "max": 19, "required": True},
            "candidate_token": {"type": "token", "required": True},
        },
        "examples": [
            "Lower the priority of a runaway worker in finalcut.service (nice 15).",
            "Renice a noisy child process in gbk-composer.service to nice 10.",
        ],
    },
    "proc_term": {
        "id": "proc_term",
        "title": "Stop process (SIGTERM)",
        "description": "Send SIGTERM to a non-MainPID worker inside an allowlisted unit's cgroup (requires a recent candidate list).",
        "risk": "high",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
            "pid": {"type": "pid", "required": True},
            "candidate_token": {"type": "token", "required": True},
        },
        "examples": [
            "Send SIGTERM to a stuck worker process in finalcut.service.",
            "Stop a runaway child process in nginx.service gracefully.",
        ],
    },
    "proc_kill": {
        "id": "proc_kill",
        "title": "Force-stop process (SIGKILL)",
        "description": "Send SIGKILL to a non-MainPID worker only as a separate confirmed step after SIGTERM.",
        "risk": "high",
        "args": {
            "unit": {"type": "enum", "values": list(ALLOWED_UNITS), "required": True},
            "pid": {"type": "pid", "required": True},
            "candidate_token": {"type": "token", "required": True},
        },
        "examples": [
            "Force-kill a worker that ignored SIGTERM (requires prior SIGTERM confirmation).",
        ],
    },
    "certbot_dry_run": {
        "id": "certbot_dry_run",
        "title": "Certbot renew dry run",
        "description": "Run certbot renew --dry-run to test TLS certificate renewal before any real renewal.",
        "risk": "low",
        "args": {},
        "examples": [
            "Test TLS certificate renewal with certbot dry run.",
            "Check if certbot renew will succeed.",
        ],
    },
    "certbot_renew": {
        "id": "certbot_renew",
        "title": "Certbot renew",
        "description": "Run certbot renew (allowed only within 10 minutes after a successful certbot_dry_run).",
        "risk": "high",
        "args": {},
        "examples": [
            "Run real certbot renew after a successful dry run.",
        ],
    },
}


def action_catalog():
    """Publicly serializable metadata for Explore (admin sessions only)."""
    return [dict(v) for v in ACTIONS.values()]


PROMPT_SPEC = """
Admin actions (ONLY when the user asks to diagnose/trace a live service, fix an issue, restart/reload a service,
renice/stop a runaway worker, or renew TLS certificates):
You may propose up to 3 allowlisted actions by appending ONE fenced block at the very end of your reply:
```actions
[{"action_id": "...", "args": {...}, "why": "one short sentence"}]
```
Allowed action_id values and args:
- service_reload: {"unit": "nginx.service"} (prefer reload over restart for nginx; runs nginx -t first)
- service_restart: {"unit": "nginx.service" | "linux-rag.service" | "finalcut.service" | "gbk-composer.service"}
- trace_strace: {"unit": <allowed unit>, "seconds": 1..10} (syscall summary only; PIDs resolved server-side)
- trace_sockets: {"unit": <allowed unit>} (ss -tanp filtered to unit cgroup PIDs)
- list_unit_procs: {"unit": <allowed unit>} (run this FIRST to get a candidate_token before renice or stop)
- proc_renice: {"unit": <allowed unit>, "pid": <int from candidate_token>, "nice": 0..19, "candidate_token": "<token>"}
- proc_term: {"unit": <allowed unit>, "pid": <int from candidate_token, never MainPID>, "candidate_token": "<token>"}
- proc_kill: {"unit": <allowed unit>, "pid": <int>, "candidate_token": "<token>"} (ONLY after proc_term already ran)
- certbot_dry_run: {} (ALWAYS propose this before certbot_renew)
- certbot_renew: {} (ONLY after a successful certbot_dry_run in the last 10 minutes)
Rules: Never propose mysql, linux-rag-live, raw PIDs without a candidate_token from sources, sysctl, deleting files,
or installing packages. Nothing runs until the admin clicks Run.
""".strip()


ACTIONS_BLOCK_RE = re.compile(r"\n?```actions\s*\n(.*?)\n```\s*$", re.S)


def extract_proposals(answer):
    """Strip trailing actions fenced block and return (clean_answer, list_of_raw_dicts)."""
    if not isinstance(answer, str):
        return "", []
    m = ACTIONS_BLOCK_RE.search(answer)
    if not m:
        return answer, []
    clean = answer[:m.start()].rstrip()
    try:
        parsed = json.loads(m.group(1).strip())
    except ValueError:
        return clean, []
    if not isinstance(parsed, list):
        return clean, []
    out = []
    for item in parsed[:MAX_PROPOSALS]:
        if isinstance(item, dict) and isinstance(item.get("action_id"), str):
            out.append({
                "action_id": item["action_id"].strip(),
                "args": item.get("args") if isinstance(item.get("args"), dict) else {},
                "why": str(item.get("why") or "").strip()[:240],
            })
    return clean, out


def _as_strict_int(v, name):
    if isinstance(v, bool) or not isinstance(v, int):
        raise Rejected(f"{name} must be an integer")
    return v


def validate_args(action_id, args, *, require_token=True):
    """Validate action_id and typed args. Returns normalized args or raises Rejected."""
    if not isinstance(action_id, str) or action_id not in ACTIONS:
        raise Rejected("unknown action")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise Rejected("args must be an object")
    spec = ACTIONS[action_id]["args"]
    extra = set(args) - set(spec)
    if extra:
        raise Rejected("unexpected argument")

    out = {}
    for name, rule in spec.items():
        if name == "candidate_token" and not require_token:
            if name in args:
                tok = args[name]
                if not isinstance(tok, str) or not (8 <= len(tok) <= 128):
                    raise Rejected("invalid candidate_token")
                out[name] = tok
            continue
        if name not in args:
            if "default" in rule:
                out[name] = rule["default"]
                continue
            if rule.get("required"):
                raise Rejected(f"missing argument: {name}")
            continue
        val = args[name]
        rtype = rule["type"]
        if rtype == "enum":
            if not isinstance(val, str) or val not in rule["values"]:
                raise Rejected(f"{name} not allowed")
            out[name] = val
        elif rtype == "int":
            iv = _as_strict_int(val, name)
            if iv < rule["min"] or iv > rule["max"]:
                raise Rejected(f"{name} out of range ({rule['min']}..{rule['max']})")
            out[name] = iv
        elif rtype == "pid":
            iv = _as_strict_int(val, name)
            if iv <= 1:
                raise Rejected("pid not allowed")
            out[name] = iv
        elif rtype == "token":
            if not isinstance(val, str) or not (8 <= len(val) <= 128):
                raise Rejected("invalid candidate_token")
            out[name] = val
        else:
            raise Rejected("unsupported argument type")
    return out


def certbot_argv(dry_run, nonce=None):
    # systemd starts this unit outside the helper's sandbox. Its default type is
    # simple, so RuntimeMaxSec (not TimeoutStartSec) bounds the running command.
    nonce = nonce or secrets.token_hex(8)
    argv = [
        "/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet",
        f"--unit=linux-rag-certbot-{nonce}",
        "-p", "TimeoutStartSec=300", "-p", "RuntimeMaxSec=300",
        "/usr/bin/certbot", "renew", "--no-random-sleep-on-renew",
    ]
    if dry_run:
        argv.append("--dry-run")
    argv.append("--non-interactive")
    return argv


def preview_argv(action_id, args):
    """Human-readable exact argv for display on the confirmation card."""
    if action_id == "service_reload":
        u = args["unit"]
        if u == "nginx.service":
            return ["nginx", "-t", "&&", "systemctl", "reload", u]
        return ["systemctl", "reload", u]
    if action_id == "service_restart":
        u = args["unit"]
        if u == "nginx.service":
            return ["nginx", "-t", "&&", "systemctl", "restart", u]
        if u == "linux-rag.service":
            return ["systemctl", "--no-block", "restart", u]
        return ["systemctl", "restart", u]
    if action_id == "trace_strace":
        return ["timeout", "-s", "INT", str(args["seconds"]), "strace", "-c", "-f", "-p", f"<{args['unit']}-cgroup-pids>"]
    if action_id == "trace_sockets":
        return ["ss", "-tanp", f"(filtered to {args['unit']} cgroup PIDs)"]
    if action_id == "list_unit_procs":
        return ["ps", "-o", "pid,ppid,ni,pcpu,rss,comm", f"(cgroup of {args['unit']})"]
    if action_id == "proc_renice":
        return ["setpriority", "PRIO_PROCESS", str(args["pid"]), str(args["nice"])]
    if action_id == "proc_term":
        return ["pidfd_send_signal", str(args["pid"]), "SIGTERM"]
    if action_id == "proc_kill":
        return ["pidfd_send_signal", str(args["pid"]), "SIGKILL"]
    if action_id == "certbot_dry_run":
        return certbot_argv(True, "<nonce>")
    if action_id == "certbot_renew":
        return certbot_argv(False, "<nonce>")
    raise Rejected("unknown action")


def display(argv):
    return " ".join(shlex.quote(str(a)) for a in argv)


def _clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("MYSQL_") and not k.startswith("XAI_")}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env["LC_ALL"] = "C"
    return env


def run_argv(argv, timeout=ACTION_DEFAULT_TIMEOUT, max_bytes=ACTION_MAX_BYTES):
    """Run argv with no shell, bounded time and memory. Returns (exit_code, text, note)."""
    p = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        env=_clean_env(),
        start_new_session=True,
    )
    buf = bytearray()
    truncated = False
    timed_out = False
    deadline = time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ)
    try:
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            for key, _ in sel.select(min(rem, 0.25)):
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if len(buf) < max_bytes:
                    take = min(len(chunk), max_bytes - len(buf))
                    buf.extend(chunk[:take])
                    if take < len(chunk):
                        truncated = True
                else:
                    truncated = True
        if timed_out:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            rc = p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = p.wait(timeout=2)
    finally:
        sel.close()
        if p.stdout:
            p.stdout.close()
    notes = []
    if timed_out:
        notes.append(f"timed out after {timeout} s")
        rc = 124
    if truncated:
        notes.append(f"output truncated at {max_bytes} bytes")
    return rc, buf.decode("utf-8", "replace"), "; ".join(notes)


def unit_cgroup_pids(unit, cgroup_root=CGROUP_ROOT):
    """Resolve (main_pid, sorted_pids) for an allowlisted systemd unit."""
    if unit not in ALLOWED_UNITS:
        raise Rejected("unit not allowed")
    rc, out, _ = run_argv(["systemctl", "show", "-p", "MainPID", "-p", "ControlGroup", unit], timeout=5)
    if rc != 0:
        raise Rejected(f"could not inspect {unit}")
    main_pid = 0
    cgroup = ""
    for line in out.splitlines():
        k, _, v = line.partition("=")
        if k == "MainPID" and v.strip().isdigit():
            main_pid = int(v.strip())
        elif k == "ControlGroup":
            cgroup = v.strip()
    pids = set()
    if cgroup and cgroup.startswith("/") and ".." not in cgroup.split("/"):
        procs_path = os.path.join(cgroup_root, cgroup.lstrip("/"), "cgroup.procs")
        try:
            with open(procs_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = line.strip()
                    if s.isdigit():
                        pids.add(int(s))
        except OSError:
            pass
    if main_pid > 1:
        pids.add(main_pid)
    me = os.getpid()
    pids = sorted(p for p in pids if p > 1 and p != me)
    return main_pid, pids


def _parse_ps_candidates(text, main_pid):
    candidates = []
    for line in text.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 6 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        candidates.append({
            "pid": pid,
            "ppid": int(parts[1]) if parts[1].isdigit() else 0,
            "ni": parts[2],
            "pcpu": parts[3],
            "rss": int(parts[4]) if parts[4].isdigit() else 0,
            "comm": parts[5],
            "is_main": pid == main_pid,
        })
    return candidates


def _filter_ss_for_pids(text, pids):
    wanted = set(pids)
    lines = text.splitlines()
    if not lines:
        return ""
    out = [lines[0]]
    pid_re = re.compile(r"pid=(\d+)")
    for line in lines[1:]:
        found = [int(m) for m in pid_re.findall(line)]
        if any(p in wanted for p in found):
            out.append(line)
    if len(out) == 1:
        out.append("(no matching TCP sockets for this unit's PIDs)")
    return "\n".join(out)


def audit_log_path():
    return os.environ.get("RAG_ACTION_LOG") or ACTION_LOG_DEFAULT


def write_audit(session_hash, action_id, args, exit_code, duration_ms, ran_at=None, log_path=None, warning=None):
    """Append one JSON audit line to /var/log/linux-rag/actions.log (0640)."""
    path = log_path or audit_log_path()
    ts = datetime.fromtimestamp(ran_at if ran_at is not None else time.time(), tz=timezone.utc)
    safe_args = {k: v for k, v in (args or {}).items() if k != "candidate_token"}
    entry = {
        "time": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "session_hash": str(session_hash or "")[:32],
        "action": action_id,
        "args": safe_args,
        "exit_code": int(exit_code),
        "duration_ms": int(duration_ms),
    }
    if warning:
        entry["warning"] = warning
    line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, mode=0o750, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    try:
        try:
            os.chmod(path, 0o640)
        except OSError:
            pass
        os.write(fd, line)
    finally:
        os.close(fd)


def read_audit_log(window_seconds=86400, max_lines=100, clock=time.time, log_path=None):
    """Read recent audit lines for admin queries like 'what actions ran today'."""
    path = log_path or audit_log_path()
    cutoff = clock() - window_seconds
    if not os.path.exists(path):
        return "no actions recorded yet"
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                    t = datetime.strptime(rec["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                except (ValueError, KeyError, TypeError):
                    continue
                if t >= cutoff:
                    rows.append(rec)
    except OSError as e:
        return f"could not read action log: {type(e).__name__}"
    if not rows:
        return "no actions ran in this time window"
    lines = []
    for r in rows[-max_lines:]:
        args_str = json.dumps(r.get("args", {}), separators=(",", ":"))
        warning = f" warning={r['warning']}" if r.get("warning") else ""
        lines.append(
            f"{r['time']} session={r.get('session_hash', '')} action={r.get('action', '')} "
            f"args={args_str} exit={r.get('exit_code')} duration_ms={r.get('duration_ms')}{warning}"
        )
    return redact("\n".join(lines))


def reset_state():
    """Reset helper-side action state (for tests)."""
    global _last_certbot_dry_run
    with _state_lock:
        _last_certbot_dry_run = 0.0
        _recent_proc_terms.clear()
        _used_nonces.clear()


def execute(action_id, args, *, session_hash="", clock=time.time, cgroup_root=CGROUP_ROOT, log_path=None,
            start_time=None):
    """Helper-side execution. Re-validates everything, runs argv, redacts, writes audit log."""
    global _last_certbot_dry_run
    args = validate_args(action_id, args, require_token=False)
    started = time.monotonic()
    ran_at = clock()
    cmds_run = []
    parts = []
    notes = []
    candidates = None
    dry_run_ok = False
    audited = False
    audit_warning = None
    rc = 0

    def step(argv, timeout=ACTION_DEFAULT_TIMEOUT):
        c, text, note = run_argv(argv, timeout=timeout)
        cmds_run.append(display(argv))
        if note:
            notes.append(f"{display(argv)}: {note}")
        parts.append(f"$ {display(argv)}\n{text.strip()}")
        return c, text

    if action_id == "service_reload":
        unit = args["unit"]
        if unit == "nginx.service":
            rc, _ = step(["nginx", "-t"], timeout=10)
            if rc != 0:
                notes.append("aborted reload because nginx -t failed")
            else:
                rc, _ = step(["systemctl", "reload", unit], timeout=20)
        else:
            rc, _ = step(["systemctl", "reload", unit], timeout=20)

    elif action_id == "service_restart":
        unit = args["unit"]
        if unit == "nginx.service":
            rc, _ = step(["nginx", "-t"], timeout=10)
            if rc != 0:
                notes.append("aborted restart because nginx -t failed")
            else:
                rc, _ = step(["systemctl", "restart", unit], timeout=30)
        elif unit == "linux-rag.service":
            # The web process may exit as soon as systemd queues the restart.
            try:
                write_audit(session_hash, action_id, args, 0, 0, ran_at=ran_at, log_path=log_path)
            except OSError:
                raise Rejected("could not write audit log; web server restart aborted")
            audited = True
            rc, _ = step(["systemctl", "--no-block", "restart", unit], timeout=10)
            if rc == 0:
                parts.append("restart scheduled")
            else:
                write_audit(session_hash, action_id, args, rc,
                            int((time.monotonic() - started) * 1000), ran_at=ran_at, log_path=log_path)
        else:
            rc, _ = step(["systemctl", "restart", unit], timeout=30)

    elif action_id == "trace_strace":
        unit = args["unit"]
        secs = args["seconds"]
        _, pids = unit_cgroup_pids(unit, cgroup_root=cgroup_root)
        if not pids:
            raise Rejected(f"no running PIDs found in {unit}")
        argv = ["timeout", "-s", "INT", str(secs), "strace", "-c", "-f"]
        for p in pids[:MAX_TRACE_PIDS]:
            argv.extend(["-p", str(p)])
        rc, _ = step(argv, timeout=secs + 5)
        # timeout -s INT exits 124 when the time box expires normally for strace -c
        if rc == 124:
            rc = 0

    elif action_id == "trace_sockets":
        unit = args["unit"]
        _, pids = unit_cgroup_pids(unit, cgroup_root=cgroup_root)
        if not pids:
            raise Rejected(f"no running PIDs found in {unit}")
        rc, raw_text, note = run_argv(["ss", "-tanp"], timeout=10)
        cmds_run.append(f"ss -tanp (filtered to {unit}: {len(pids)} PIDs)")
        if note:
            notes.append(note)
        filtered = _filter_ss_for_pids(raw_text, pids)
        parts.append(f"$ ss -tanp  # filtered to {unit}\n{filtered}")

    elif action_id == "list_unit_procs":
        unit = args["unit"]
        main_pid, pids = unit_cgroup_pids(unit, cgroup_root=cgroup_root)
        if not pids:
            raise Rejected(f"no running PIDs found in {unit}")
        starts = {}
        for pid in pids:
            try:
                starts[pid] = process_start_time(pid)
            except OSError:
                pass
        argv = ["ps", "-o", "pid=,ppid=,ni=,pcpu=,rss=,comm=", "-p", ",".join(str(p) for p in pids)]
        rc, raw_text, note = run_argv(argv, timeout=5)
        cmds_run.append(display(argv))
        if note:
            notes.append(note)
        candidates = []
        for c in _parse_ps_candidates(raw_text, main_pid):
            pid = c["pid"]
            try:
                if pid not in starts or process_start_time(pid) != starts[pid]:
                    continue
            except OSError:
                continue
            c["start_time"] = starts[pid]
            candidates.append(c)
        header = "PID     PPID    NI  %CPU  RSS_KB  MAIN  COMM"
        body = [header]
        for c in candidates:
            body.append(
                f"{c['pid']:<7} {c['ppid']:<7} {c['ni']:<3} {c['pcpu']:<5} {c['rss']:<7} "
                f"{'yes' if c['is_main'] else 'no':<5} {c['comm']}"
            )
        parts.append(f"$ {display(argv)}\n" + "\n".join(body))

    elif action_id in PROCESS_ACTIONS:
        unit = args["unit"]
        pid = args["pid"]
        if isinstance(start_time, bool) or not isinstance(start_time, int) or start_time < 0:
            raise Rejected("process start time missing; run list_unit_procs again")

        def check_member():
            main_pid, pids = unit_cgroup_pids(unit, cgroup_root=cgroup_root)
            if pid not in pids or pid <= 1 or pid == os.getpid():
                raise Rejected(f"pid {pid} is not inside {unit} cgroup")
            if action_id != "proc_renice" and pid == main_pid:
                raise Rejected("refusing to signal MainPID; use service_restart instead")

        def check_start():
            try:
                actual = process_start_time(pid)
            except OSError:
                raise Rejected(f"pid {pid} is no longer running; run list_unit_procs again") from None
            if actual != start_time:
                raise Rejected(f"pid {pid} changed since it was listed; run list_unit_procs again")

        term_key = (unit, pid, start_time)
        if action_id == "proc_kill":
            with _state_lock:
                t_term = _recent_proc_terms.get(term_key)
            if t_term is None or ran_at - t_term > PROC_TERM_WINDOW:
                raise Rejected("SIGKILL requires a confirmed SIGTERM for this process first")

        check_member()
        try:
            fd = os.pidfd_open(pid)
        except OSError as e:
            raise Rejected(f"could not open pid {pid} ({type(e).__name__})") from None
        shown = display(preview_argv(action_id, args))
        try:
            check_member()
            check_start()
            if action_id == "proc_renice":
                check_start()
                os.setpriority(os.PRIO_PROCESS, pid, args["nice"])
                try:
                    check_start()
                except Rejected:
                    audit_warning = f"pid {pid} changed or exited during renice; priority change may have affected another process"
            else:
                sig = signal.SIGTERM if action_id == "proc_term" else signal.SIGKILL
                signal.pidfd_send_signal(fd, sig)
            rc = 1 if audit_warning else 0
            cmds_run.append(shown)
            parts.append(f"$ {shown}\n")
            if audit_warning:
                notes.append(audit_warning)
        except OSError as e:
            rc = 1
            cmds_run.append(shown)
            parts.append(f"$ {shown}\n{type(e).__name__}: process operation failed")
        finally:
            os.close(fd)
        if action_id == "proc_term" and rc == 0:
            with _state_lock:
                _recent_proc_terms[term_key] = ran_at

    elif action_id == "certbot_dry_run":
        rc, _ = step(certbot_argv(True), timeout=CERTBOT_PROCESS_TIMEOUT)
        if rc == 0:
            dry_run_ok = True
            with _state_lock:
                _last_certbot_dry_run = ran_at

    elif action_id == "certbot_renew":
        with _state_lock:
            t_dry = _last_certbot_dry_run
        if ran_at - t_dry > CERTBOT_DRY_RUN_WINDOW:
            raise Rejected("certbot renew requires a successful certbot_dry_run within the last 10 minutes")
        rc, _ = step(certbot_argv(False), timeout=CERTBOT_PROCESS_TIMEOUT)

    else:
        raise Rejected("unknown action")

    duration_ms = int((time.monotonic() - started) * 1000)
    output = "\n\n".join(parts)
    if len(output.encode("utf-8")) > ACTION_MAX_BYTES:
        output = output.encode("utf-8")[:ACTION_MAX_BYTES].decode("utf-8", "replace")
        notes.append("output truncated")
    output = redact(output)
    if notes:
        output += "\n(" + "; ".join(notes) + ")"
    cmd_str = redact(" ; ".join(cmds_run))

    if not audited:
        try:
            write_audit(session_hash, action_id, args, rc, duration_ms, ran_at=ran_at, log_path=log_path, warning=audit_warning)
        except OSError as e:
            notes.append(f"audit log write failed: {type(e).__name__}")

    res = {
        "ok": rc == 0,
        "action_id": action_id,
        "args": {k: v for k, v in args.items() if k != "candidate_token"},
        "cmd": cmd_str,
        "ran_at": ran_at,
        "exit_code": rc,
        "duration_ms": duration_ms,
        "output": output,
    }
    if candidates is not None:
        res["candidates"] = candidates
    if dry_run_ok:
        res["dry_run_ok"] = True
    return res


def handle_request(payload, log_path=None):
    """Helper side: payload is JSON after 'ACTION '. Returns JSON-able dict."""
    try:
        req = json.loads(payload)
        if not isinstance(req, dict):
            raise Rejected("bad request")
        action_id = req.get("action_id")
        args = req.get("args")
        if not isinstance(args, dict):
            raise Rejected("bad request")
        session_hash = str(req.get("session_hash") or "")[:32]
    except (ValueError, TypeError):
        return {"ok": False, "error": "bad request"}
    try:
        verify_request(req)
        args = dict(args)
        start_time = args.pop("start_time", None) if action_id in PROCESS_ACTIONS else None
        return execute(action_id, args, session_hash=session_hash, log_path=log_path, start_time=start_time)
    except Rejected as e:
        return {"ok": False, "error": str(e)}
    except FileNotFoundError:
        return {"ok": False, "error": "required binary not installed"}
    except Exception as e:
        return {"ok": False, "error": f"action failed ({type(e).__name__})"}


def run_remote(action_id, args, session_hash="", *, nonce=None, expiry=None, issued_at=None):
    """Web server side: send a signed ACTION request to root helper over Unix socket."""
    sock_path = os.environ.get("RAG_LIVE_SOCKET", "")
    if not sock_path:
        raise NotDelivered("live helper socket is not configured")
    if not nonce or expiry is None or issued_at is None:
        raise NotDelivered("action confirmation is missing")
    mac = _action_mac(action_id, args, nonce, expiry, issued_at)
    payload = json.dumps(
        {"action_id": action_id, "args": args, "session_hash": session_hash,
         "nonce": nonce, "expiry": expiry, "issued_at": issued_at, "hmac": mac},
        separators=(",", ":"),
    ).encode("utf-8")
    timeout = CERTBOT_SOCKET_TIMEOUT if action_id in ("certbot_dry_run", "certbot_renew") else 40
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(sock_path)
        except OSError:
            raise NotDelivered("live helper is unreachable") from None
        s.sendall(b"ACTION " + payload + b"\n")
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise RuntimeError("helper closed connection")
            hdr += chunk
        (n,) = struct.unpack("!I", hdr)
        if n > 2_000_000:
            raise RuntimeError("helper response too large")
        buf = bytearray()
        while len(buf) < n:
            chunk = s.recv(min(65536, n - len(buf)))
            if not chunk:
                raise RuntimeError("helper closed connection")
            buf.extend(chunk)
    return json.loads(buf.decode("utf-8"))
