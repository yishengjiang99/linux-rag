"use strict";

const $ = (id) => document.getElementById(id);
function esc(v) {
  return String(v).replace(/[&<>"']/g, (c) => {
    if (c === "&") return "&amp;";
    if (c === "<") return "&lt;";
    if (c === ">") return "&gt;";
    if (c === '"') return "&quot;";
    return "&#39;";
  });
}
function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}
const TCP_STATES = new Set(["UNKNOWN","ESTABLISHED","SYN_SENT","SYN_RECV","FIN_WAIT_1","FIN_WAIT_2","TIME_WAIT","CLOSE","CLOSE_WAIT","LAST_ACK","LISTEN","CLOSING","NEW_SYN_RECV"]);
function tcpState(v) {
  return TCP_STATES.has(v) ? v : "UNKNOWN";
}
const fmt = (x) => {
  const n = Number(x);
  return (Number.isFinite(n) ? n : 0).toLocaleString("en-US");
};
const paths = {
  mem: "M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  sched: "M3 5h8v4H3z M13 5h8v4h-8z M3 14h4v4H3z M10 14h11v4H10z",
  pipe: "M3 6h6v12H3z M15 6h6v12h-6z M9 10h6m-6 4h6",
  file: "M5 3h9l5 5v13H5z M13 3v6h6M8 13h8m-8 4h6",
  tcp: "M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4m-6 4v-4h12v4",
  prev: "M6 5v14M18 5L8 12l10 7z",
  next: "M18 5v14M6 5l10 7-10 7z",
  pause: "M8 5v14m8-14v14",
  play: "M7 4v16l12-8z",
};
function icon(name) {
  return (
    '<svg viewBox="0 0 24 24" fill="' +
    (name === "play" ? "currentColor" : "none") +
    '" stroke="currentColor" stroke-width="' +
    (name === "pause" ? "4" : "1.8") +
    '" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' +
    paths[name] +
    '"/></svg>'
  );
}
const labs = {
  mem: [
    "Memory",
    "Virtual memory",
    "Page residency",
    "Watch the grid fill as the program writes one byte per page. Pause at the second pass to compare fault counts, then step through the released pages. Select a cell to inspect it.",
    "Resident pages",
    "mincore.2",
    "mmap.2",
    "madvise.2",
  ],
  sched: [
    "CPU",
    "CPU scheduler",
    "Worker placement",
    "Compare the elapsed time for two workers sharing one CPU with a run on separate CPUs, when available. Each mark is a completed block of work. Gaps can include waiting, preemption, or interpreter overhead.",
    "Elapsed time",
    "sched_setaffinity.2",
    "sched.7",
  ],
  pipe: [
    "Pipes",
    "Pipes & epoll",
    "Read readiness",
    "Pause after the first read. Compare the two epoll results while the pipe still has 1,024 bytes, then step to the one-byte write. Both observers watch the same read end.",
    "Unread bytes",
    "epoll.7",
    "pipe.7",
    "epoll_wait.2",
  ],
  file: [
    "Files",
    "File descriptors",
    "Shared offsets",
    "Watch A and B move together after dup(). C opened the same file independently. Step through unlink() and check which descriptors can still read. Letters stand for the lab’s actual descriptors.",
    "Open descriptors",
    "dup.2",
    "open.2",
    "unlink.2",
  ],
  tcp: [
    "TCP",
    "TCP sockets",
    "Local loopback",
    "Watch the receive queues as a client sends two messages. Check the server after the client closes its write side. The server can still reply on the same connection.",
    "Queued bytes",
    "tcp.7",
    "recv.2",
    "shutdown.2",
  ],
};
// Fixed upstream revision so the line anchors stay meaningful. This may differ
// from the kernel running the lab. These are references, not observed stacks.
const kernelRefs = {
  mem: ["mm/mincore.c", 232, 287],
  sched: ["kernel/sched/syscalls.c", 1320, 1338],
  pipe: ["fs/eventpoll.c", 1887, 1907],
  file: ["fs/file.c", 1379, 1394],
  tcp: ["net/ipv4/tcp.c", 2978, 3000],
};
const HISTORY = 96;
let lab = "mem",
  running = true,
  info = {},
  frames = [],
  at = 0,
  selected = null;
let recording = false,
  source = null,
  timer = null,
  liveFrames = [],
  generation = 0;
let signal = "Connecting";
const hues = {
  mint: "var(--mint)",
  sky: "var(--sky)",
  sun: "var(--sun)",
  coral: "var(--coral)",
  cell: "var(--cell)",
};
function legend(items) {
  $("legend").innerHTML = items
    .map(([c, s]) => '<span><i class="sw" style="background:' + hues[c] + '"></i>' + s + "</span>")
    .join("");
}
function explain(operation, text, rows) {
  $("operation").textContent = operation;
  $("why").textContent = text;
  $("facts").replaceChildren(
    ...rows.map(([k, v]) => {
      const row = document.createElement("div");
      row.className = "fact";
      const key = document.createElement("span");
      const value = document.createElement("b");
      key.textContent = k;
      value.textContent = v;
      row.append(key, value);
      return row;
    }),
  );
}
function scene(key) {
  lab = key;
  selected = null;
  $("ask").href = "./#lens-" + key;
  const [path, first, last] = kernelRefs[key];
  $("kernelRef").href = `https://github.com/torvalds/linux/blob/v6.12/${path}#L${first}-L${last}`;
  $("kernelRef").textContent = `Linux 6.12 reference · ${path}:${first}`;
  for (const b of $("nav").children) b.setAttribute("aria-pressed", String(b.dataset.key === lab));
  const [, title, mode, notes, metric, ...links] = labs[lab];
  $("title").textContent = title;
  $("mode").textContent = mode;
  $("trytitle").textContent = "What to watch";
  $("try").textContent = notes;
  $("timelineNote").textContent = "Timeline · " + metric + " per sample";
  $("sources").innerHTML = links
    .map((slug) => {
      const [name, n] = slug.split(".");
      return (
        '<a target="_blank" rel="noreferrer" href="https://man7.org/linux/man-pages/man' +
        n +
        "/" +
        slug +
        '.html">' +
        name +
        "(" +
        n +
        ")</a>"
      );
    })
    .join("");
  $("stage").innerHTML = "";
  draw();
}
for (const [key, values] of Object.entries(labs)) {
  const b = document.createElement("button");
  b.dataset.key = key;
  const longer = { mem: "", sched: " scheduler", pipe: " & epoll", file: "", tcp: " sockets" }[key];
  b.innerHTML = icon(key) + "<span>" + values[0] + '<span class="long">' + longer + "</span></span>";
  b.onclick = () => scene(key);
  $("nav").append(b);
}
$("prev").innerHTML = icon("prev");
$("next").innerHTML = icon("next");
function count(bits) {
  return bits.split("1").length - 1;
}
function renderMemory(d) {
  const present = count(d.bits),
    delta = present - count(d.prev),
    unit = esc(fmt(info.page / 1024)) + " KiB";
  let title, txt;
  if (d.op === "map") {
    title = "mmap(256 pages)";
    txt =
      "The program has a virtual address range. The grid shows which pages are resident in RAM before the first write.";
  }
  if (d.op === "touch") {
    title = "store 1 byte × " + d.touch.length + " pages";
    txt =
      "Writing to new pages makes Linux back them with memory. The highlighted cells show which pages became resident in this sample.";
  }
  if (d.op === "again") {
    title = "rewrite " + d.touch.length + " pages";
    txt =
      "The program touched the same pages again. Compare the minor fault count with the first pass, when Linux had to supply the pages.";
  }
  if (d.op === "drop" || d.op === "clear") {
    title = "madvise(…, MADV_DONTNEED)";
    txt =
      d.op === "drop"
        ? "The program discarded pages " +
          num(d.offset) +
          "–" +
          (num(d.offset) + 63) +
          ". Their virtual addresses are still valid. A later write can bring the pages back."
        : "The program discarded the entire anonymous mapping’s contents. The next pass starts with a fresh mapping.";
  }
  if (!$("pages")) {
    $("stage").innerHTML =
      '<div class="between"><span class="mono">256 pages · ' +
      unit +
      ' each</span><span id="resident" class="mono"></span></div><div class="pages" id="pages" role="group" tabindex="0" aria-label="Page residency map. Use the arrow keys to select a page.">' +
      Array.from({ length: 256 }, (_, i) => '<span data-i="' + i + '" class="pixel"></span>').join("") +
      '</div><div id="memInfo" class="mono"></div>';
    $("pages").onkeydown = (e) => {
      const cols = getComputedStyle($("pages")).gridTemplateColumns.split(" ").length;
      const step = { ArrowRight: 1, ArrowLeft: -1, ArrowUp: -cols, ArrowDown: cols }[e.key];
      if (!step) return;
      e.stopPropagation();
      e.preventDefault();
      selected = selected === null ? 0 : Math.max(0, Math.min(255, selected + step));
      setPlaying(false);
    };
    $("pages").onclick = (e) => {
      if (e.target.dataset.i != null) {
        selected = Number(e.target.dataset.i);
        setPlaying(false);
      }
    };
  }
  $("resident").textContent = present + " resident";
  const touched = new Set(d.touch);
  for (const cell of $("pages").children) {
    const i = Number(cell.dataset.i),
      on = d.bits[i] === "1",
      was = d.prev[i] === "1";
    const value = on ? (was ? (touched.has(i) ? 4 : 1) : 2) : was ? 3 : 0;
    cell.dataset.v = value;
    cell.classList.toggle("chosen", selected === i);
    cell.title =
      "Page " + i + " · " + ["Not resident", "Resident", "Newly resident", "Released", "Rewritten"][value];
  }
  $("memInfo").innerHTML =
    selected === null
      ? "<span>Page 0</span><span>Page 255</span>"
      : "<span>Page " +
        selected +
        " · offset " +
        esc(fmt(selected * info.page)) +
        " B</span><span>" +
        (d.bits[selected] === "1" ? "Resident" : "Not resident") +
        "</span>";
  legend([
    ["cell", "Not resident"],
    ["mint", "Resident"],
    ["sun", "New"],
    ["sky", "Rewritten"],
    ["coral", "Released"],
  ]);
  explain(title, txt, [
    ["In RAM", fmt((present * info.page) / 1024) + " KiB"],
    ["Resident change", (delta > 0 ? "+" : "") + delta + " pages"],
    ["Thread minor faults", "+" + d.minor],
  ]);
}
function meter(n, max, color, units = 24) {
  return (
    '<div class="meter" role="img" aria-label="' +
    n +
    " bytes on a " +
    max +
    ' byte scale">' +
    Array.from({ length: units }, (_, i) => {
      const pc = Math.max(0, Math.min(100, ((n * units) / max - i) * 100));
      return '<i style="background:linear-gradient(90deg,' + color + " " + pc + "%,var(--cell) " + pc + '%)"></i>';
    }).join("") +
    "</div>"
  );
}
function renderPipe(d) {
  const cond = d.left > 0 && !d.et && d.lt;
  const why =
    d.op === "eagain"
      ? "The pipe is empty and its writer is open. The nonblocking read returned EAGAIN instead of waiting."
      : cond
        ? "Bytes are still available. The level-triggered observer reports readiness again. The edge-triggered observer has already delivered its event."
        : d.op === "write"
          ? "A write reached the pipe. Each observer immediately performs one epoll wait with a zero timeout. Both results come from this pipe."
          : d.left === 0
            ? "The pipe contains no unread bytes. Both observers poll without blocking. The write end is still open."
            : "These observers report read readiness after the operation shown.";
  const title =
    d.op === "poll"
      ? "epoll_wait(timeout = 0)"
      : (d.op === "write" ? "write" : "read") +
        "(" +
        fmt(d.arg) +
        " B) → " +
        (d.op === "eagain" ? "EAGAIN" : fmt(d.n) + " B");
  const tile = (name, n, c) =>
    '<div class="slot"><div class="mono">' +
    name +
    '</div><div class="number" style="color:' +
    (n ? c : "var(--faint)") +
    '">' +
    (n ? "1 event" : "0 events") +
    "</div></div>";
  $("stage").innerHTML =
    '<div><div class="between"><span>Pipe buffer</span><span class="mono">' +
    esc(fmt(d.left)) +
    " B unread</span></div>" +
    meter(num(d.left), 4096, hues.mint, 32) +
    '<div class="axis mono"><span>0 B</span><span>4 KiB view</span></div></div><div class="pair">' +
    tile("Level · EPOLLIN", d.lt, hues.mint) +
    tile("Edge · EPOLLET", d.et, hues.sky) +
    "</div>";
  legend([
    ["mint", "Unread data"],
    ["cell", "Empty space in view"],
  ]);
  explain(title, why, [
    ["FIONREAD", esc(fmt(d.left)) + " B"],
    ["Pipe capacity", fmt(d.capacity) + " B"],
    ["Poll timeout", "0 ms"],
  ]);
}
function renderFiles(d) {
  const ops = {
    open: ['A = open("demo")', "A refers to a new open file description. Its offset starts at the first byte."],
    dup: [
      "B = dup(A)",
      "B is another descriptor for the same open file description. A read through either descriptor advances the same offset.",
    ],
    independent: [
      'C = open("demo")',
      "C points to the same file through a separate open file description. Its offset moves independently.",
    ],
    seekB: [
      "lseek(B, 0, SEEK_SET)",
      "Rewinding B also rewinds A. Both refer to the same open file description. C keeps its position.",
    ],
    unlink: [
      'unlink("demo")',
      "The directory entry is gone. The open descriptors keep access to the file even though its hard link count has reached zero.",
    ],
  };
  const id = d.op.slice(-1);
  const [op, why] =
    ops[d.op] ||
    (d.op.startsWith("read")
      ? [
          "read(" + id + ', 3) → "' + d.result + '"',
          id === "C"
            ? "Only C advances. It has its own offset, even though it reads the same file."
            : "A and B share an offset through dup(). Each still-open alias sees the new position.",
        ]
      : [
          "close(" + id + ")",
          Object.keys(d.pos).length
            ? "This descriptor is closed. The others keep their references to the file."
            : "The last descriptor is closed. The file has no directory entry left in this experiment.",
        ]);
  const labels = ["A", "B", "C"];
  $("stage").innerHTML =
    '<div class="filename"><span>' +
    (d.linked ? "demo" : "demo · unlinked") +
    "</span><span>" +
    (d.links === null ? "No open handles" : esc(d.links) + " hard link" + (d.links === 1 ? "" : "s")) +
    "</span></div>" +
    labels
      .map((k) => {
        const x = d.pos[k];
        const color = k === "C" ? hues.sky : hues.mint;
        const chars = [..."LINUX KERNEL"]
          .map(
            (ch, i) =>
              '<span class="letter" style="' +
              (i < x
                ? "background:" + color + ";color:var(--graph)"
                : i === x
                  ? "box-shadow:inset 2px 0 " + color
                  : "") +
              '">' +
              (ch === " " ? "·" : ch) +
              "</span>",
          )
          .join("");
        return (
          '<div class="fdrow ' +
          (x == null ? "off" : "") +
          '"><b>FD ' +
          k +
          '</b><div class="fdbar">' +
          chars +
          '</div><span class="mono" style="text-align:right">' +
          (x == null ? "—" : x + " B") +
          "</span></div>"
        );
      })
      .join("");
  legend([
    ["mint", "A / B shared offset"],
    ["sky", "C independent offset"],
  ]);
  explain(op, why, [
    ["Open descriptors", Object.keys(d.pos).length],
    ["Path lookup", d.linked ? "Present" : "Missing"],
    ["File size at creation", "12 B"],
  ]);
}
function renderTCP(d) {
  const descriptions = {
    connect: [
      "connect() + accept()",
      "Two sockets are connected over the local loopback interface. Each side has a receive queue of its own.",
    ],
    send: [
      "client.sendall(2,048 B)",
      "Bytes travel from the client into the server’s receive queue. The server has not read this batch yet.",
    ],
    peek: [
      "server.recv(MSG_PEEK) → " + d.n + " B",
      "The server inspected the data without consuming it. Compare its unread bytes with the preceding sample.",
    ],
    recv: [
      "server.recv() → " + fmt(d.n) + " B",
      "The server consumed part of the data. The remaining bytes stay in its receive queue.",
    ],
    drain: [
      "server.recv() → " + fmt(d.n) + " B",
      "The server read the queued bytes. Both directions are still open.",
    ],
    finish: [
      "client.shutdown(SHUT_WR)",
      "The client closed only its sending side. The server can still send data to the client.",
    ],
    eof: [
      "server.recv() → " + d.n + " B",
      d.n
        ? "The server received more buffered data before EOF."
        : "A zero-length result on this stream signals end of input. The other direction is still available.",
    ],
    reply: [
      "server.sendall(1,024 B)",
      "The server sent a reply after the client closed its write side. Look at the client’s unread count.",
    ],
    partial: [
      "client.recv() → " + d.n + " B",
      "The client read part of the reply. Its receive queue holds the rest.",
    ],
    read: [
      "client.recv() → " + d.n + " B",
      "The client read the remaining reply. An empty queue by itself does not signal end of input.",
    ],
    last: [
      "server.shutdown(SHUT_WR)",
      "Both sides have now shut down their sending direction. These states come from the sockets’ TCP_INFO snapshots.",
    ],
    ended: [
      "client.recv() → " + d.n + " B",
      "The client checked the end of the stream. The next cycle uses a new connection.",
    ],
  };
  const block = (name, state, n, c) =>
    '<div class="slot"><div class="mono">' +
    name +
    '</div><div class="value" style="color:' +
    c +
    '">' +
    state +
    "</div>" +
    meter(n, 4096, c, 16) +
    '<div class="mono">' +
    fmt(n) +
    " B unread</div></div>";
  $("stage").innerHTML =
    '<div class="pair">' +
    block("Client", tcpState(d.a), num(d.qa), hues.sky) +
    block("Server", tcpState(d.b), num(d.qb), hues.mint) +
    '</div><div class="sock mono">TCP · 127.0.0.1</div>';
  legend([
    ["sky", "Client queue"],
    ["mint", "Server queue"],
    ["cell", "4 KiB view"],
  ]);
  explain(...descriptions[d.op], [
    ["Client receive queue", fmt(d.qa) + " B"],
    ["Server receive queue", fmt(d.qb) + " B"],
    ["State source", "TCP_INFO"],
  ]);
}
function renderSched(d) {
  const span = Math.max(20, Math.ceil(d.ms / 5) * 5);
  const tracks = [0, 1]
    .map((i) => {
      const w = d.workers[i],
        color = i ? hues.sky : hues.mint;
      const label = "Worker " + (i ? "B" : "A");
      if (!w)
        return (
          '<div><div class="lanehead">' +
          label +
          '</div><div class="lane"><span class="idle mono">Idle</span></div></div>'
        );
      return (
        '<div><div class="lanehead"><span>' +
        label +
        (w.core == null ? "" : " · CPU " + (w.core === 0 ? "A" : "B")) +
        "</span><code>" +
        num(w.cpu).toFixed(1) +
        " ms CPU · " +
        (w.wait == null ? "wait unavailable" : num(w.wait).toFixed(1) + " ms queued") +
        '</code></div><div class="lane" role="img" aria-label="' +
        w.marks.length +
        ' work blocks completed">' +
        w.marks
          .map(
            (ms) =>
              '<i style="background:' +
              color +
              ";left:clamp(0px," +
              (num(ms) / span) * 100 +
              '%,calc(100% - 2px))"></i>',
          )
          .join("") +
        "</div></div>"
      );
    })
    .join("");
  $("stage").innerHTML =
    tracks +
    '<div class="axis mono">' +
    [0, 0.25, 0.5, 0.75, 1].map((t) => "<span>" + fmt(span * t) + " ms</span>").join("") +
    "</div>";
  const descr = {
    one: [
      "One worker · baseline",
      "A single worker runs a short CPU task. The marks show when each 512 KiB checksum completed. The target is about 7 ms of thread CPU time.",
    ],
    same: [
      "Two workers · one CPU",
      "Both workers are pinned to the same logical CPU. Look for alternating clusters as Linux shares it between them.",
    ],
    split: [
      "Two workers · separate CPUs",
      "Each worker has its own logical CPU. Their work can overlap. Compare elapsed time with a sample where both share a CPU.",
    ],
    free: [
      "Default CPU placement",
      "The lab could not pin all workers. Linux chose their placement. Each mark shows when one checksum completed.",
    ],
  };
  legend([
    ["mint", "Worker A"],
    ["sky", "Worker B"],
  ]);
  explain(...descr[d.op], [
    ["Elapsed time", num(d.ms).toFixed(2) + " ms"],
    ["Total worker CPU", d.workers.reduce((a, r) => a + r.cpu, 0).toFixed(2) + " ms"],
    ["Work blocks", d.workers.reduce((a, r) => a + r.marks.length, 0)],
  ]);
}
function metric(f, key = lab) {
  const d = f[key];
  if (!d || d.error) return 0;
  switch (key) {
    case "mem":
      return count(d.bits);
    case "sched":
      return d.ms;
    case "pipe":
      return d.left;
    case "file":
      return Object.keys(d.pos).length;
    case "tcp":
      return d.qa + d.qb;
  }
}
function spark(a) {
  if (a.length < 2) return "";
  const max = Math.max(...a),
    min = Math.min(...a);
  const pts = a
    .map(
      (v, i) =>
        (1 + (i * 98) / (a.length - 1)).toFixed(1) +
        "," +
        (max === min ? 15 : 27 - ((v - min) * 24) / (max - min)).toFixed(1),
    )
    .join(" ");
  return (
    '<svg aria-hidden="true" class="spark" viewBox="0 0 100 30" preserveAspectRatio="none"><polyline points="' +
    pts +
    '" fill="none" stroke="#188578" stroke-width="1.8" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>'
  );
}

function activity(f) {
  const series = frames.slice(Math.max(at - 39, 0), at + 1);
  const stats = [
    ["Resident pages", "mem", ""],
    ["Worker elapsed", "sched", " ms"],
    ["Pipe unread", "pipe", " B"],
    ["TCP queued", "tcp", " B"],
  ];
  if (!$("metrics").children.length)
    $("metrics").innerHTML = stats
      .map(
        ([label, key]) =>
          '<button type="button" class="metric" data-key="' +
          key +
          '"><span class="mname">' +
          label +
          '</span><span class="between"><span class="mval"></span></span></button>',
      )
      .join("");
  for (const [i, [, key, unit]] of stats.entries()) {
    const button = $("metrics").children[i];
    button.querySelector(".mval").textContent = f[key].error
      ? "—"
      : fmt(Math.round(metric(f, key) * 10) / 10) + unit;
    button.querySelector(".spark")?.remove();
    button
      .querySelector(".between")
      .insertAdjacentHTML("beforeend", spark(series.filter((r) => !r[key].error).map((r) => metric(r, key))));
  }
}
$("metrics").onclick = (e) => {
  const target = e.target.closest("button");
  if (target) scene(target.dataset.key);
};
function status() {
  const label = running ? signal : "Paused · " + (recording ? "replay" : "live");
  if ($("status").textContent !== label) $("status").textContent = label;
  $("status").className = "pill" + (label === "Live lab" ? " live" : label === "Unavailable" ? " fail" : "");
  $("play").innerHTML = icon(running ? "pause" : "play");
  $("play").setAttribute("aria-label", running ? "Pause" : recording ? "Play" : "Resume live");
  $("follow").hidden = recording || running;
  $("switchMode").hidden = false;
  $("switchMode").textContent = recording ? "Try live" : "Replay";
  for (const id of ["play", "seek", "example"]) $(id).disabled = !frames.length;
  if (!frames.length) $("prev").disabled = $("next").disabled = true;
}
function draw() {
  if (!frames.length) {
    $("prev").disabled = true;
    $("next").disabled = true;
    return;
  }
  const f = frames[at],
    d = f[lab];
  $("sample").textContent = "Sample " + String(f.id + 1).padStart(2, "0");
  if (!d || d.error) {
    $("stage").innerHTML = '<p class="missing">This experiment is unavailable on this machine.</p>';
    $("legend").innerHTML = "";
    explain("No measurement", "This sample could not be collected. Other experiments can continue.", [
      ["Reason", d?.error || "No sample"],
    ]);
  } else {
    ({ mem: renderMemory, sched: renderSched, pipe: renderPipe, file: renderFiles, tcp: renderTCP })[lab](d);
  }
  $("seek").max = frames.length - 1;
  $("seek").value = at;
  $("clock").textContent = f.t.toFixed(1) + " s";
  $("seek").setAttribute("aria-valuetext", "Sample " + (f.id + 1) + ", " + f.t.toFixed(1) + " seconds");
  $("prev").disabled = at === 0;
  $("next").disabled = at >= frames.length - 1;
  const a = frames.map((f) => metric(f)),
    peak = Math.max(1, ...a);
  $("ticks").innerHTML = a
    .map(
      (n, k) =>
        '<span style="height:' +
        (n / peak) * 100 +
        '%" class="' +
        (k === at ? "active" : k < at ? "past" : "") +
        '"></span>',
    )
    .join("");
  activity(f);
}

function describe() {
  $("runtime").textContent = recording ? "Recorded Linux session" : "Shared Linux session";
  $("method").textContent =
    (recording ? "Replaying a recorded Linux session. " : "Streaming a shared Linux lab. ") +
    "Independent experiments run about every " +
    Math.round(info.interval * 1000) +
    " ms. CPU labels are relative. Each worker mark shows a completed checksum. Each sparkline has its own scale.";
  status();
  draw();
}

function setPlaying(on) {
  running = on;
  if (running && !recording) {
    frames = liveFrames.slice();
    at = Math.max(0, frames.length - 1);
  }
  status();
  draw();
}
function jump(k) {
  if (!frames.length) return;
  at = Math.max(0, Math.min(k, frames.length - 1));
  setPlaying(false);
}
$("play").onclick = () => setPlaying(!running);
$("prev").onclick = () => jump(at - 1);
$("next").onclick = () => jump(at + 1);
$("seek").oninput = (e) => jump(+e.target.value);
$("follow").onclick = () => setPlaying(true);
window.addEventListener("keydown", (ev) => {
  if (!frames.length || ev.target.matches("input,button,a") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.code === "Space") {
    ev.preventDefault();
    setPlaying(!running);
  }
  if (ev.key === "ArrowLeft" || ev.key === "ArrowRight") {
    ev.preventDefault();
    jump(at + (ev.key === "ArrowLeft" ? -1 : 1));
  }
});

// A fresh generation prevents a late replay response or a queued EventSource
// message from replacing a user's more recent choice.
function stop() {
  generation++;
  if (source) source.close();
  source = null;
  clearTimeout(timer);
}
function begin(replay) {
  stop();
  recording = replay;
  running = true;
  at = 0;
  frames = [];
  liveFrames = [];
  signal = "Connecting";
  $("stage").textContent = replay ? "Loading the recording…" : "Waiting for a lab sample…";
  for (const id of ["legend", "why", "facts", "metrics", "ticks", "sample", "runtime", "method", "clock"])
    $(id).textContent = "";
  $("operation").textContent = "Reading samples…";
  status();
  return generation;
}

async function replay(example = false) {
  const request = begin(true);
  try {
    const r = await fetch("lens.json");
    if (!r.ok) throw Error("replay");
    const body = await r.json();
    if (request !== generation) return;
    info = body.info;
    frames = body.frames;
    signal = "Replay";
    at = 0;
    if (example) {
      const op = { mem: "again", pipe: "read", sched: "same", tcp: "reply", file: "unlink" }[lab];
      at = Math.max(
        0,
        frames.findIndex((f) => f[lab].op === op),
      );
      running = false;
    }
    describe();
    timer = setInterval(() => {
      if (running && !document.hidden) {
        at = (at + 1) % frames.length;
        draw();
      }
    }, info.interval * 1000);
  } catch (e) {
    if (request !== generation) return;
    signal = "Unavailable";
    status();
    $("stage").textContent = "The recording could not be loaded. Try the live lab or reload the page.";
    $("operation").textContent = "No data";
  }
}

function live() {
  const request = begin(false);
  if (!window.EventSource) return replay();
  source = new EventSource("api/lens");
  // Some reverse proxies buffer event streams. Fall back to an explicitly
  // labeled replay if the first packet or any subsequent heartbeat stalls.
  function fail() {
    if (request === generation) replay();
  }
  timer = setTimeout(fail, 5500);
  source.onerror = () => {
    // A closed stream, including the 10 minute limit, reconnects on its own.
    // Fall back to the recording only when the browser gives up.
    if (request !== generation) return;
    if (source && source.readyState === EventSource.CONNECTING) return;
    fail();
  };
  source.onmessage = (event) => {
    if (request !== generation) return;
    clearTimeout(timer);
    timer = setTimeout(fail, 5500);
    const packet = JSON.parse(event.data);
    if (!liveFrames.length) info = { page: packet.page, interval: packet.interval };
    liveFrames.push(packet.frame);
    if (liveFrames.length > HISTORY) liveFrames.shift();
    // Pausing freezes an immutable view while the live window keeps advancing.
    if (!running) return;
    frames = liveFrames.slice();
    at = frames.length - 1;
    if (signal !== "Live lab") {
      signal = "Live lab";
      describe();
    } else draw();
  };
}
$("example").textContent = "View a recorded example";
$("example").onclick = () => replay(true);
$("switchMode").onclick = () => (recording ? live() : replay());
window.addEventListener("pagehide", stop);
window.addEventListener("pageshow", (e) => {
  if (e.persisted) recording ? replay() : live();
});
scene(lab);
live();
