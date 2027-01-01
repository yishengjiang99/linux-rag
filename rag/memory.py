"""Per-session conversation memory: bounded summary plus the last two turns."""
import re

SUMMARY_CAP = 1200
ANSWER_CAP = 1500
RECENT_MAX = 2
QUERY_CAP = 300
PRIVATE_CORPORA = ("action", "cmd", "live", "prod")

REFERENCE = re.compile(
    r"\b(it|its|it's|they|them|their|this|that|those|these|more|same|also|above|previous|"
    r"earlier|again|he|she|his|her|there|then|one|ones|details|continue|further)\b",
    re.I,
)

REWRITE_SYSTEM = """Rewrite the user's new question as one standalone search query for Linux docs.
Use the conversation only to resolve references such as "it", "that" or "more details".
Return only the search query, on one line, with no quotes or explanation."""

DISTILL_SYSTEM = """Update a short conversation summary.
Merge the old summary with the older turn that is leaving recent history.
Keep entities, file names, syscalls, decisions and open questions. Drop filler.
Return only the new summary, at most 1200 characters."""


def new_state():
    return {
        "summary": "",
        "summary_admin": False,
        "recent": [],
        "pending": [],
        "conv_gen": 0,
        "distilling": False,
    }


def clip(text, cap):
    text = "" if text is None else str(text)
    return text if len(text) <= cap else text[:cap]


def has_history(s):
    return bool(s.get("summary") or s.get("recent") or s.get("pending"))


def clearly_standalone(q):
    words = re.findall(r"\S+", q)
    return len(words) > 12 and not REFERENCE.search(q)


def drop_admin_history(s):
    """Remove admin turns and an admin-derived summary. Caller holds the session lock."""
    before = (len(s["recent"]), len(s["pending"]), s["summary_admin"], s["summary"])
    s["recent"] = [t for t in s["recent"] if not t.get("admin")]
    s["pending"] = [t for t in s["pending"] if not t.get("admin")]
    if s["summary_admin"]:
        s["summary"] = ""
        s["summary_admin"] = False
    after = (len(s["recent"]), len(s["pending"]), s["summary_admin"], s["summary"])
    if before != after:
        s["conv_gen"] += 1
        return True
    return False


def reset(s):
    s["summary"] = ""
    s["summary_admin"] = False
    s["recent"] = []
    s["pending"] = []
    s["conv_gen"] += 1


def remember(s, turn, admin_now):
    """Store a finished turn. Returns True if an older turn aged out and should be distilled."""
    if turn.get("admin") and not admin_now:
        return False
    s["recent"].append({
        "q": clip(turn.get("q", ""), 2000),
        "answer": clip(turn.get("answer", ""), ANSWER_CAP),
        "admin": bool(turn.get("admin")),
    })
    aged = False
    while len(s["recent"]) > RECENT_MAX:
        s["pending"].append(s["recent"].pop(0))
        aged = True
    if len(s["pending"]) > 4:
        s["pending"] = s["pending"][-4:]
    return aged or bool(s["pending"])


def history_text(s):
    lines = []
    if s.get("summary"):
        lines.append("Summary: " + s["summary"])
    for t in s.get("pending", []) + s.get("recent", []):
        lines.append("User: " + t["q"])
        lines.append("Assistant: " + t["answer"])
    if not lines:
        return ""
    return "Conversation so far:\n" + "\n".join(lines)


def rewrite_messages(s, q):
    last = s["recent"][-1] if s["recent"] else None
    parts = []
    if s.get("summary"):
        parts.append("Summary: " + s["summary"])
    if last:
        parts.append("Last question: " + last["q"])
        parts.append("Last answer: " + last["answer"])
    parts.append("New question: " + q)
    return [
        {"role": "system", "content": REWRITE_SYSTEM},
        {"role": "user", "content": "\n".join(parts)},
    ]


def distill_messages(summary, pending):
    parts = ["Old summary: " + (summary or "(none)")]
    for t in pending:
        parts.append("Older question: " + t["q"])
        parts.append("Older answer: " + t["answer"])
    return [
        {"role": "system", "content": DISTILL_SYSTEM},
        {"role": "user", "content": "\n".join(parts)},
    ]


def clean_query(text, fallback):
    line = (text or "").strip().splitlines()[0].strip().strip('"').strip("'") if (text or "").strip() else ""
    line = clip(line, QUERY_CAP).strip()
    return line or fallback


def turn_is_admin(session_admin, sources):
    if session_admin:
        return True
    return any(isinstance(s, dict) and s.get("corpus") in PRIVATE_CORPORA for s in (sources or []))
