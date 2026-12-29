# Linux RAG

Ask questions about Linux and get answers that cite the man page, kernel doc or source lines they came from. Live at https://grepawk.com/rag.

- **Retrieval:** SQLite FTS5 with BM25. No embeddings, no vector DB, nothing to pay for except the model call.
- **Answers:** Grok (`grok-4.20-0309-non-reasoning`) via the xAI API, given only the retrieved chunks.
- **Stack:** Python 3.10+ standard library only (`http.server`, `sqlite3`, `urllib`). No dependencies.

## What it's good for

- **Which syscall does X?** "Which syscall creates a pipe with flags?" gives `pipe2`, its x86_64 number from `syscall_64.tbl`, and `do_pipe2` in `fs/pipe.c`.
- **What does this flag do?** `EPOLLEXCLUSIVE`, `MAP_POPULATE`, `O_TMPFILE`, `SO_REUSEPORT`, `MSG_ZEROCOPY`.
- **Explain a kernel panic:** upload the oops text and ask "explain this panic". It pulls the matching mm/fault code and the docs on taint flags and KASAN.
- **Why is nginx returning 502 right now?** (admin) Live nginx access/error tails, a status-code / top-5xx-path / upstream-error summary, nginx configs, and the nginx journal.
- **Is MySQL slow right now? Any long-running queries?** (admin) Live, read-only MySQL: selected global status (including approx. QPS and slow queries), processlist with query values redacted, InnoDB status summary, and table sizes.
- **What are the top 5xx paths in the last hour?** (admin) Live nginx access summary (status counts and top 5xx paths) plus the access-log tail.
- **Is the disk or memory close to full?** (admin) Live health: memory from /proc/meminfo, `df -h` and inode use.
- **Which services failed or got OOM-killed recently?** (admin) Live health (failed units, recent OOM kills) and journal warnings.
- **When do the TLS certs expire?** (admin) A `cmd` source runs `openssl x509 -noout -enddate -subject` on each Let's Encrypt cert and cites the dates.
- **Any errors in the finalcut logs in the last hour?** (admin) Live journal for the finalcut unit (and last-hour warnings).
- **What failed on the server last night?** (admin) Live and hourly journal warnings, failed units and the kernel log.
- **Where in the kernel does X happen?** "Where does execve copy argv?", "How does the OOM killer pick a victim?"
- **What does this /proc or /sys field mean?** "What does Dirty in /proc/meminfo mean?", "How do I read /proc/pressure/memory?", "What does vm.swappiness do?" Each answer puts a real sample of the file next to the proc(5) page or kernel doc section that explains it.
- **What is this server actually set to?** (admin) "Is THP enabled on prod?", "What's net.core.somaxconn here?", "Which sysctl.d files override defaults?" These are answered from a live, redacted read of the server's own /proc, /sys and /etc at ask time (hourly index as fallback).
- **Read your own config or log:** upload a systemd unit or nginx conf and ask what it does or why it breaks.

## Command sources (admin only)

Some questions are answered best by running a check, not by reading a file. For admin asks, keywords in the question pick from a fixed list of read-only command templates. The root live helper runs them and the redacted output becomes a `cmd` source, placed before live and prod sources. The label shows the exact command and the time it ran.

| template | runs | picked when the question asks about |
|---|---|---|
| `tls_expiry` | `openssl x509 -noout -enddate -subject -in <cert>` for each `/etc/letsencrypt/live/*/fullchain.pem` (found by the helper, never taken from the question) | TLS/SSL certs expiring or renewal |
| `disk` | `df -h` and `df -i` | disk, inodes, free space |
| `memory` | `free -m` | memory, RAM, swap |
| `failed_units` | `systemctl --failed --no-pager` | failed services or units |
| `oom_kills` | `journalctl -k --since "7 days ago" --no-pager -o short-iso`, then OOM lines filtered in Python | OOM kills, out of memory |
| `nginx_access` | nginx access log, plus `access.log.1` if needed, filtered by time in Python: top 20 paths, status breakdown, latest 20 entries | 4xx, 5xx, 404, 403, 502, client errors, not found, top URIs or paths, access logs. httpd and Apache map to nginx |
| `journal_unit` | `journalctl -u <unit> --since <window> --no-pager -n 500` | logs or errors of an allowlisted unit |

For `nginx_access`, `status` is `4xx`, `5xx`, one code from 400 to 599, or `all` (used for top URIs across all statuses). `window` is `15m`, `1h`, `6h` or `24h`; "last day" and "today" map to `24h`, and the default is `1h`. Query strings are removed from paths and entries are redacted. `nginx_5xx` remains an alias that defaults to 5xx. Questions about access logs, URIs or status codes do not also read the service journal.

For `journal_unit`, the unit must be in `RAG_JOURNAL_UNITS` and the window must be one of `15m`, `1h`, `6h`, `24h` (default `1h`).

Safety:

- The model never writes a command. Keywords pick a template id, and the helper checks the id and arguments again before running anything. Unknown ids, units outside the allowlist, windows outside the enum, and strings like `nginx; rm -rf /` or `$(id)` are rejected.
- Commands run as argv lists, never through a shell.
- Each command has a timeout (`RAG_CMD_TIMEOUT`, 5 s) and an output cap (`RAG_CMD_MAX_BYTES`, 64 KB), enforced while reading its output. Checking all certificates stops after 15 s. `MYSQL_*` is stripped from the environment. Output is redacted like every other source.
- Only fullchain certs are read, and openssl prints only dates and the subject. Private keys are never read.
- `cmd` sources are admin only, like `live`. Public asks never run commands.
- No extra model call is made to choose a command.

## Corpora

| corpus | source | granularity | size |
|---|---|---|---|
| `man` | man-pages project, sections 2, 3, 4, 5, 7, 8 (+2const/2type/3const/3type/3head) | one man page section | 11.8k chunks, 14 MB |
| `kdocs` | kernel `Documentation/**/*.rst` (no translations) | rst section | 28.7k chunks, 57 MB |
| `src` | kernel `include/uapi`, `kernel/`, `mm/`, `net/core`, `fs/*.c` + `fs/{proc,notify,iomap,kernfs,ramfs}`, `arch/x86/entry` (incl. syscall tables), `include/linux/syscalls.h` | one function, or a ~60-line region of structs/macros | 47.7k chunks, 66 MB |
| `sys` | sample snapshot of ~55 /proc, /sys and /etc files from a Linux 6.12 box (`samples/sys_snapshot.json`, redacted, reviewable in git), each tagged with its man page and kernel doc | one file, or one sysctl subtree (`vm.*`, `net.ipv4.*`, ...) | 67 chunks, 0.2 MB |
| `prod` (admin only) | this server's nginx configs, systemd units, nginx error/access log tails, journal warnings, kernel log, syslog tail, plus the same /proc, /sys, /etc snapshot, collected hourly | 60–80 lines | ~590 chunks, 2.3 MB |
| `live` (admin only) | the same allowlist plus nginx log tails and summaries, read-only MySQL status, server health, journal (last hour) and an auth.log count-only summary, read at ask time, redacted, BM25-ranked in memory (cached ~30s). Hourly `prod` is the fallback if the live helper is down. Paths and caps are in `sample.env` / `/etc/linux-rag/live.env` | 60–80 lines | in memory |
| `cmd` (admin only) | output of a fixed read-only command run on this server at ask time, picked by keywords in the question, redacted. The source label shows the exact command and when it ran | one command result | in memory |
| uploads | your text files, max 3 × 1 MB, per session | 50 lines | in memory |

`kdocs` also includes `Documentation/ABI` (one chunk per sysfs/procfs attribute). When a snapshot chunk matches, retrieval adds the matching section of its man page and kernel doc (the `Docs:` line on each snapshot) to the context.

The public indexes add up to about 145 MB on disk. The kernel sparse checkout is about 180 MB and man-pages about 21 MB.

## Privacy and safety

- **Redaction:** `prod` text passes through `rag/redact.py` before anything is written to disk (tests: `tests/test_redact.py`). It removes IPv4/IPv6/MAC addresses, emails, secrets in `key=value` / `KEY: value` / JSON form (password, token, secret, api key, cookie, session, ...), sensitive query parameters, `user:pass@` URLs, Authorization/Cookie headers, Bearer tokens, PEM and SSH keys, JWTs, and GitHub/xAI/Stripe/AWS/Slack/Google tokens. It also removes long hex and base64 blobs. In access logs, user agents become a coarse class (`UA:bot(curlbot)`, `UA:mobile-browser`) and referer query strings are dropped.
- **Files that are never read:** the collectors list files first and drop anything matching the denylist before opening it: `*.env`, keys, certs, `letsencrypt`, `htpasswd`, `shadow`/`gshadow`, `sudoers`, SSH host keys, `authorized_keys`, `/proc/<pid>/{environ,cmdline,mem,fd}`, and anything named secret/credential/password/token.
- **Snapshots:** `/etc/passwd` and `/etc/group` keep system accounts only, and group member lists are emptied. The public sample keeps only the distro's static ids (< 100). `/proc/net/tcp` addresses are masked. The public sample also replaces the box's hostname.
- **`prod` / `live` access:** results come back only for a session that logged in with the admin password. Everyone else never searches the prod index or triggers a live read. Live sources are labeled with the read time. Denylisted paths are never opened; text is redacted before it is ranked or sent to the model. MySQL credentials are loaded from `/etc/linux-rag/mysql.env` (0600) into the live helper only, via systemd, and are never read from an application `.env`. Those values never appear in chunks, logs, or errors, and are stripped from every helper subprocess except the mysql client (`MYSQL_PWD`). If the variables are unset, MySQL sources are skipped.
- **Uploads:** stored in an in-memory SQLite database per session. Nobody else can see them, and they're dropped when the session idles out (2 h).
- **Limits:** 40 requests/min per IP on every endpoint, 5 login attempts/min, 10 uploads/min, 20 questions/day per IP and 400/day overall. Each answer gets ~14k characters of context and 700 max tokens.
- **Untrusted text:** the UI writes all text with `textContent` and the CSP allows no inline script. The system prompt treats sources and questions as untrusted text.

## Build and run locally

```sh
scripts/build_index.sh                              # clones linux (sparse) + man-pages into corpora/, builds data/*.db (incl. sys.db from samples/)
python3 -m rag.snapshot --local samples/sys_snapshot.json  # optional: refresh the public sample from this machine, then review the diff
python3 -m rag.collect_prod --ssh root@HOST data/prod.db   # optional: read-only ssh, redacted
export XAI_API_KEY=...  RAG_ADMIN_PASSWORD=...       # admin login needs >= 12 chars
python3 -m rag.server                                # http://127.0.0.1:8795/rag/
python3 -m unittest discover -s tests -t .           # redactor, rate limits, chunking, retrieval, server
```

Config (env): `RAG_PORT` (8795), `RAG_DATA` (./data), `RAG_MODEL`, `RAG_MAX_TOKENS` (700), `RAG_PER_IP_DAILY` (20), `RAG_GLOBAL_DAILY` (400), `RAG_REQ_PER_MIN` (40). Live helper paths and caps: see `sample.env`.

## Deploy (grepawk.com)

```sh
XAI_API_KEY=... deploy/deploy.sh root@64.23.239.208
```

What it does (idempotent):
1. Runs the tests and rsyncs the code to `/opt/linux-rag`.
2. Creates the `linux-rag` system user, `/var/lib/linux-rag` (data, 0750) and `/etc/linux-rag/secrets` (root:root 0600).
3. Generates `RAG_ADMIN_PASSWORD` into `/etc/linux-rag/secrets` if it isn't there yet, without printing it. If the server has no `XAI_API_KEY`, it writes yours there, sent over ssh stdin.
4. Builds the public indexes on the server as `linux-rag`.
5. Installs `linux-rag.service` (127.0.0.1:8795), `linux-rag-live.service` (root helper: redacted live reads over a unix socket at ask time), plus `linux-rag-collect.service` and an hourly `.timer` that rebuilds the admin index as root (read-only, redacted).
6. Restarts the service and checks `/rag/api/health`.

nginx: the `/rag/` location lives in finalcut's `nginx/finalcut-site.conf`, installed by finalcut's deploy. Deploy this service before that route goes live.

To read the admin password on the server: `grep RAG_ADMIN_PASSWORD /etc/linux-rag/secrets` (root only).
