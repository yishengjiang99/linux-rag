# Linux RAG

Linux RAG answers questions about Linux syscalls, kernel internals, man pages, and server behavior. Answers cite the sources they used. Try it at [https://grepawk.com/rag/](https://grepawk.com/rag/).

Search uses SQLite FTS5 and BM25. Grok writes the answers. The server uses only the Python standard library, and the frontend is plain HTML, CSS, and JavaScript.

## Kernel Lens

Run `python3 -m rag.server` and open [Kernel Lens](http://127.0.0.1:8795/rag/lens) or use the link on the chat page. The lab works without an API key, a search index, or an admin login. It runs on the Linux server and sends measurements to the browser.

Start with **Pipes & epoll** and select **View a recorded example**. After a partial read the pipe still contains 1,024 bytes. The level-triggered observer reports one event and the edge-triggered observer reports none. Step forward twice to see what happens when the writer adds one byte.

| View | Experiment | What the display measures |
|---|---|---|
| Memory | Write, rewrite, and discard pages of a private anonymous mapping | Residency from `mincore` and changes in the sampler thread’s minor faults |
| CPU scheduler | Run short checksum workloads alone, on one logical CPU, and on separate CPUs when available | Work completion times, thread CPU clocks, and run queue wait from the worker’s own `schedstat` where available |
| Pipes & epoll | Watch one nonblocking pipe through two epoll instances | Unread bytes from `FIONREAD` and events returned by each zero-timeout poll |
| Files | Duplicate a descriptor, open the same file again, seek, and unlink it | File offsets, link count and reads through the remaining descriptors |
| TCP sockets | Exchange data over loopback, peek, half-close, then reply | Socket states from `TCP_INFO` and bytes waiting in each receive queue |

Pause and scrub the last 96 samples or switch to the 25-sample replay. The experiments advance independently. The source links point to Linux 6.12 for stable line references. The running kernel can differ. The marks on a CPU lane show completed work. Gaps can have several causes and do not identify individual scheduler switches. **Ask Linux RAG** opens an editable example question for the current view. Only pressing Send submits a question.

### How the lab runs

- On Linux, `GET /rag/api/lens` streams server-sent events from a single unprivileged sampler, roughly one frame every 650 ms. The same route works without the `/rag` prefix. Up to 24 readers share the sampler per server process, and one address may hold at most 4 streams. A slow reader skips stale frames. The sampler releases the temporary file, sockets, pipe and mapping after its last reader disconnects.
- The public stream is limited to the lab’s own operations. It takes no paths, commands, process IDs or workload parameters. It uses a private temporary directory and loopback sockets, and exposes relative CPU labels. It does not use the root helper, production indexes, host counters, admin session or model API.
- The browser falls back to [a recorded run](samples/lens.json) if live mode is disabled, unsupported, busy or stalled. The header distinguishes live and recorded data. Preserve streaming at the reverse proxy. The response sends `X-Accel-Buffering: no` and `Cache-Control: no-cache`, plus a keep-alive comment when no frame is ready. Each stream ends after 10 minutes, and the browser reconnects.
- Live mode is on by default. `RAG_LENS_LIVE=0` is an emergency off switch that serves only the replay. To refresh the recording, run `python3 -m rag.lens > samples/lens.new.json` on Linux with two available CPUs, inspect the result and copy it to `samples/lens.json` before running tests.

## Example questions

### Public

- Which syscall creates a pipe with flags? Which syscall replaces the current process with a new program?
- What is the x86_64 syscall number of openat?
- What does EPOLLEXCLUSIVE do? What is the difference between MAP_PRIVATE and MAP_SHARED?
- Where in the kernel does execve copy argv? How does the kernel pick which process the OOM killer kills?
- What does Dirty in /proc/meminfo mean? How do I read /proc/pressure/memory?
- Explain this kernel panic: paste a short oops or panic into the question. For a longer one, upload the log as a text file and ask "Explain this kernel panic."
- Upload a systemd unit or nginx config and ask "What does this config do?"
- Follow-up chat: ask "Show me C code for audio in Linux", then "more details", then "how do I handle errors in that code?"

### Admin

Log in with the admin button to include server data.

- Why is nginx returning 502 right now?
- What are the top 4xx URIs in the last day?
- What are the top 5xx paths in the last hour?
- When do the TLS certs expire?
- Is the disk or memory close to full?
- Which services failed or got OOM-killed recently?
- Is MySQL slow right now? Any long-running queries?
- Any errors in the nginx logs in the last hour?
- What is net.core.somaxconn set to on this server?
- Ask "Why is nginx returning 502 right now?", then follow up with "what about the last day?"

## Corpora

| Corpus | Access | Contents |
|---|---|---|
| `kdocs` | Public | Kernel `Documentation` `.rst` and `.txt` files, excluding translations, plus `Documentation/ABI` attributes. |
| `man` | Public | Linux man-pages sections 2, 3, 4, 5, 7, and 8, plus the `*const`, `*type`, and `*head` subsections. |
| `src` | Public | Selected kernel source: `include/uapi`, `kernel/`, `mm/`, `net/core`, parts of `fs/`, `arch/x86/entry` including syscall tables, and `include/linux/syscalls.h`. |
| `sys` | Public | A redacted sample snapshot of `/proc`, `/sys`, and `/etc` files, stored in [samples/sys_snapshot.json](samples/sys_snapshot.json). |
| `prod` | Admin | Hourly index of this server's nginx configs, systemd units, logs, services, listening ports, and system snapshots. |
| `live` | Admin | Current server configs, logs, health, journals, and MySQL status, read for admin questions. |
| `cmd` | Admin | Output of allowlisted read-only commands selected by the question. |
| `upload` | Own session | Up to 3 text files, each up to 1,000,000 bytes, indexed in an in-memory SQLite database for that session. |

When a `sys`, `prod`, or `live` snapshot matches, search can add the man page or kernel documentation section that explains it.

## Chat UI

- **Citations.** Numbered citations appear as clickable chips. Clicking one opens the source list and highlights that source. Each source has a badge showing its corpus; the table above is the legend for these badges. Public documentation sources link to man7.org, docs.kernel.org, or the kernel source on GitHub.
- **Conversation memory.** Each server session keeps a summary of at most 1,200 characters and the last 2 turns. Each stored answer is cut to 1,500 characters.
- **Query rewriting.** For a follow-up such as "more details", a small Grok call rewrites the question using the summary and the last turn. The rewritten query is used for BM25 search, command matching, and live search, and is shown with the answer. If rewriting fails or times out, search uses the original question. Rewriting is skipped when there is no history, and for questions longer than 12 words that contain none of a fixed set of reference words.
- **Rolling summary.** When a turn leaves the last 2, a background call merges it into the summary. The summary keeps entities, file names, syscalls, decisions, and open questions. If it exceeds 1,200 characters, it is truncated.
- **Answer context.** The answer prompt includes the summary and recent turns before the sources. The model is told to use this history only to understand the question and to cite the current sources for facts.
- **New chat.** The New chat button calls `POST /api/chat/reset`, which clears the server's summary and recent turns, then clears the page. If the request fails, the page keeps the conversation and shows an error.
- **Composer.** The text box starts at about three rows and grows as you type, up to 40% of the viewport height. It shrinks after sending. The page focuses it on load, except on touch devices.
- **Hotkeys.** Enter inserts a new line, and Shift+Enter does the same. Cmd+Enter on Mac or Ctrl+Enter on other platforms sends the message. Enter during IME composition does not send.
- **Dark mode.** The page follows the system color preference until you use the theme toggle. The chosen theme is saved in `localStorage`.

The browser saves up to 60 public messages in `sessionStorage` so the conversation survives a reload of the same tab.

## Command sources

For admin questions, keywords select up to 4 commands from [rag/cmds.py](rag/cmds.py). Choosing a command does not require a model call. The model never writes commands.

| Template | Arguments | What it reads or runs |
|---|---|---|
| `tls_expiry` | None | `openssl x509 -noout -enddate -subject -in <cert>` for Let's Encrypt `fullchain.pem` files found by the helper. |
| `disk` | None | `df -h` and `df -i`. |
| `memory` | None | `free -m`. |
| `failed_units` | None | `systemctl --failed --no-pager`. |
| `oom_kills` | None | Kernel journal for the last 7 days, filtered to OOM messages. |
| `nginx_access` | `status`, `window` | Nginx access log, plus the uncompressed `.1` rotated log if needed. Returns the top 20 paths, status counts, and latest 20 entries. |
| `nginx_5xx` | `status`, `window` | Variant of `nginx_access` that accepts only 5xx statuses and defaults to `5xx`. |
| `journal_unit` | `unit`, `window` | `journalctl -u <unit>` for a configured unit and time window, up to the last 500 lines. |

Arguments:

- `status`: `4xx`, `5xx`, `all`, or one status code from 400 to 599. `nginx_access` defaults to `4xx`.
- `window`: `15m`, `1h`, `6h`, or `24h`. Default: `1h`. "Last day" and "today" select `24h`.
- `unit`: a unit listed in `RAG_JOURNAL_UNITS`, containing only letters, digits, `_`, `.`, `@`, or `-`.

Safety model:

- Only admin questions run commands.
- The web server sends a template id and arguments over the `/run/linux-rag/live.sock` Unix socket to the root helper, `linux-rag-live.service`. The socket is mode 0660.
- The helper validates the template and every argument again. Unknown templates, extra arguments, and invalid values are rejected.
- Commands execute as argument lists with `shell=False`.
- Each command has a 5-second timeout (`RAG_CMD_TIMEOUT`) and a 65,536-byte output cap (`RAG_CMD_MAX_BYTES`). Certificate checks cover at most 40 certificates and stop after 15 seconds.
- The certificate command accepts only `fullchain.pem` files and prints the expiry date and subject. It does not read private keys.
- MySQL environment variables are removed from command subprocesses. Output is redacted before it leaves the helper. Access-log paths have query strings removed.

## Live sources and redaction

The root helper collects live data for admin questions:

- Nginx configs and systemd units, nginx access and error logs, and a summary of nginx status codes and upstream errors.
- Kernel logs, journal warnings, and the last hour of journal entries for configured units.
- A snapshot of selected `/proc`, `/sys`, and `/etc` files.
- Server health: load, memory, disk and inode usage, top processes, failed units, OOM kills, listening ports, and certificate expiry dates.
- Read-only MySQL status, process list, InnoDB status, and table sizes. Only a fixed set of `SHOW` and `SELECT` statements is allowed, and query values are redacted. MySQL is skipped if its credentials are not configured.
- Counts from the authentication log, without usernames or addresses.

The default live cache lasts 30 seconds. The helper redacts the text, and search returns up to 12 live chunks ranked with BM25. If the helper is unavailable, the hourly `prod` index still provides server data.

[rag/redact.py](rag/redact.py) removes passwords, tokens, API keys, credential headers and URLs, PEM blocks, SSH keys, email addresses, IP and MAC addresses, phone numbers, and long hex or base64 strings. In access logs it also removes referrer query strings and replaces user agents with a broad category. `prod` data is redacted before it is written to disk. `live` data is redacted before ranking.

Collectors apply a path denylist before opening files. It excludes environment files, keys, certificates, `/etc/letsencrypt`, shadow files, sudoers, SSH files, and sensitive process files. The certificate checks are the exception and read only public certificate files. Snapshots keep only system accounts from `/etc/passwd` and `/etc/group`, and empty the group member lists.

## Privacy

- Only a session logged in with the admin password can search `prod`, read `live` data, or run `cmd` commands.
- Answers from an admin session, answers with `cmd`, `live`, or `prod` sources, and questions asked as admin stay in the browser's memory. They are never saved to `sessionStorage`.
- Logout removes admin messages from the page. The same happens when the server reports that the session is no longer admin or the status check fails.
- On the server, logout or a non-admin session removes admin turns and clears any summary containing admin content.
- If the user logs out, the admin state changes, or the chat is reset while an answer is in flight, the server discards that answer. It neither stores nor returns it.
- Uploads and sessions are held in memory. Sessions expire after 2 hours of inactivity. New chat clears conversation history but does not remove uploads; remove uploads with their attachment controls.
- Selected source text, conversation context, and the question are sent to the xAI API to generate answers.
- The UI inserts user and model text as text nodes. Its Content Security Policy does not allow inline scripts.

## Architecture

```mermaid
flowchart LR
    B[Browser at /rag/] --> N[nginx]
    N --> S[linux-rag web server]
    S --> P[(Public SQLite indexes)]
    S --> U[(In-memory sessions, uploads, history)]
    S -->|admin only| D[(Hourly prod index)]
    S -->|admin only, Unix socket| H[linux-rag-live root helper]
    H --> L[Live reads and allowlisted commands]
    C[Hourly collect timer] --> D
    S --> G[Grok via xAI API]
```

The web server runs as the unprivileged `linux-rag` user and serves both the frontend and the JSON API. It orders context as uploads, `cmd`, `live`, `prod`, then the public corpora.

## Limits and cost controls

| Limit | Default |
|---|---|
| Questions per visitor IP per day | 20 (`RAG_PER_IP_DAILY`), reset at UTC midnight |
| Questions across all visitors per day | 400 (`RAG_GLOBAL_DAILY`), reset at UTC midnight |
| Requests per visitor IP, all endpoints | 40 per minute (`RAG_REQ_PER_MIN`) |
| Login attempts per IP | 5 per minute |
| Uploads per IP | 10 per minute |
| Uploaded files | 3 per session, 1,000,000 bytes each, text only |
| Question length | 2,000 characters |
| Sessions | 5,000 maximum, expire after 2 hours idle |
| Source context per answer | 14,000 characters; 2,000 per source, or 6,000 for an access-log report |
| Answer model | `grok-4.20-0309-non-reasoning` (`RAG_MODEL`) |
| Answer length | 700 tokens (`RAG_MAX_TOKENS`) |
| Concurrent model calls | 4 for answers, plus 2 separate slots for memory calls |

The first question makes one model call. A follow-up normally adds at most two small calls: one to rewrite the query (80 tokens, 5-second timeout) and one to update the summary (250 tokens, 15-second timeout). The daily cap counts questions, not these extra calls. The server logs token usage for each model call.

## Run locally

The chat setup requires Python 3 with SQLite FTS5, Git, and an xAI API key. For the visual experiments alone, follow [Kernel Lens](#kernel-lens).

```sh
scripts/build_index.sh
export XAI_API_KEY='your-api-key'
export RAG_ADMIN_PASSWORD='choose-a-local-password-of-12-or-more-characters'
python3 -m rag.server
```

Open http://localhost:8795/rag/. [`scripts/build_index.sh`](scripts/build_index.sh) clones a sparse copy of the Linux kernel and the man-pages repository into `corpora/` and builds the public indexes in `data/`. It also accepts custom directories: `scripts/build_index.sh [CORPORA_DIR] [DATA_DIR]`. If updating an existing checkout fails, it rebuilds from that checkout.

Optional commands:

```sh
# Refresh the public sample from this machine, then review the changes.
python3 -m rag.snapshot --local samples/sys_snapshot.json

# Build an admin index from a remote server over SSH.
python3 -m rag.collect_prod --ssh root@HOST data/prod.db
```

The server reads environment variables directly. It does not load [sample.env](sample.env) automatically. That file documents the live helper's settings.

| Variable | Default | Purpose |
|---|---|---|
| `XAI_API_KEY` | None | xAI API key. |
| `RAG_ADMIN_PASSWORD` | None | Admin password. Admin login is disabled if it is shorter than 12 characters. |
| `RAG_HOST`, `RAG_PORT` | Loopback address, `8795` | Web server address and port. |
| `RAG_DATA` | `./data` | Directory containing the indexes. |
| `RAG_LIVE_SOCKET` | None | Unix socket of the live helper. |
| `RAG_LENS_LIVE` | Live on Linux | Emergency off switch. Set to `0` to serve only the replay. |
| `RAG_MODEL`, `RAG_MAX_TOKENS` | See limits above | Model and answer length. |
| `RAG_PER_IP_DAILY`, `RAG_GLOBAL_DAILY`, `RAG_REQ_PER_MIN` | See limits above | Usage limits. |

Without `RAG_LIVE_SOCKET`, command sources return nothing, and admin questions collect live data directly from the local machine. To use a helper, run `python3 -m rag.live --serve PATH`, setting `RAG_LIVE_SOCKET` to the same path for the web server.

Live and command settings include `RAG_LIVE_CACHE_TTL`, file and log limits, `RAG_JOURNAL_UNITS`, `RAG_CMD_TIMEOUT`, `RAG_CMD_MAX_BYTES`, and `RAG_CERT_GLOB`. See [sample.env](sample.env) for the rest of the helper configuration.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

The tests use Python's `unittest` and mock the Grok API. They cover indexing, retrieval, command validation, live reads, redaction, rate limits, the HTTP server, conversation memory, and Kernel Lens experiments, streaming and replay.

## Deploy

```sh
deploy/deploy.sh root@HOST
```

Run [`deploy/deploy.sh`](deploy/deploy.sh) from a checkout with root SSH access to the server. Both machines need `rsync`. The script:

1. Runs the tests and copies the code to `/opt/linux-rag`, excluding `.git`, data, and corpora.
2. Creates the `linux-rag` system user and the data and configuration directories if needed.
3. Creates the admin password if none is configured. If the server has no xAI API key and `XAI_API_KEY` is set locally, it sends that key to the server over SSH.
4. Builds the public indexes as `linux-rag`.
5. Installs the systemd units, runs the admin collector, enables the hourly collection timer, and restarts `linux-rag-live` and `linux-rag`.
6. Checks `/rag/api/health`.

In production, systemd loads secrets from `/etc/linux-rag/secrets` for the web server. The live helper loads `/etc/linux-rag/live.env`, created from `sample.env` if missing, and optional MySQL credentials from `/etc/linux-rag/mysql.env`. The web server listens on loopback port 8795, and nginx proxies `/rag/` to it.

Rollback tarballs of previous versions are kept separately in `/root/linux-rag-rollback`. The deploy script does not create them or perform rollbacks.
