// Linux RAG chat UI. All user, model and server text is written with textContent
// or text nodes; nothing is parsed as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const STORE = "rag_chat_v2"; // v1 stored admin answers; it is removed on load
const OLD_STORE = "rag_chat_v1";
const PRIVATE_CORPORA = ["action", "cmd", "live", "prod"];
const MAX_STORED = 60;

const state = {
  messages: [],   // {role: "user"|"assistant"|"system", text, sources?, pending?}
  admin: false,
  adminEnabled: true,
  files: [],
  busy: false,
  epoch: 0,        // changes on logout or when the server reports non-admin after admin
  statusSeq: 0,
};

// ---------- API ----------

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const r = await fetch("api/" + path, { credentials: "same-origin", ...opt });
  let d = {};
  try { d = await r.json(); } catch (e) { d = { error: "Bad response from the server (" + r.status + ")." }; }
  if (!r.ok) {
    const err = new Error(d.error || "Request failed (" + r.status + ").");
    err.status = r.status;
    err.retryable = d.retryable === true;
    throw err;
  }
  return d;
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

// ---------- storage ----------

function hasPrivateSources(m) {
  return Array.isArray(m.sources) && m.sources.some((s) => s && PRIVATE_CORPORA.includes(s.corpus));
}

function isAdminMessage(m) {
  return !!m.admin || hasPrivateSources(m);
}

// Admin answers and their sources stay in memory only.
function save() {
  try {
    const msgs = state.messages.filter((m) => !m.pending && !isAdminMessage(m)).slice(-MAX_STORED);
    sessionStorage.setItem(STORE, JSON.stringify(msgs));
  } catch (e) { /* storage full or blocked: conversation just won't survive reload */ }
}

function load() {
  try {
    sessionStorage.removeItem(OLD_STORE);
    const raw = sessionStorage.getItem(STORE);
    const msgs = raw ? JSON.parse(raw) : [];
    if (Array.isArray(msgs)) {
      state.messages = msgs.filter((m) => m && typeof m.text === "string" && ["user", "assistant", "system"].includes(m.role)
        && !isAdminMessage(m));
    }
    save();
  } catch (e) { state.messages = []; }
}

// Drop every admin message and invalidate admin requests still in flight.
function clearAdmin(invalidate = true) {
  const had = state.messages.some(isAdminMessage);
  if (invalidate) state.epoch++;
  state.messages = state.messages.filter((m) => !isAdminMessage(m));
  save();
  if (had || invalidate) render();
}

// ---------- markdown subset ----------

const INLINE = /(`+)([\s\S]*?[^`])\1(?!`)|\[(\d{1,3})\]|\*\*([^*\n]+?)\*\*|__([^_\n]+?)__/g;

function citeChip(n, sources) {
  const b = el("button", "cite", String(n));
  b.type = "button";
  const src = (sources || []).find((s) => s.n === n);
  b.title = src ? "Source " + n + ": " + src.label : "Source " + n;
  b.setAttribute("aria-label", b.title);
  b.dataset.n = String(n);
  return b;
}

function inline(text, parent, sources) {
  let last = 0;
  INLINE.lastIndex = 0;
  let m;
  while ((m = INLINE.exec(text)) !== null) {
    if (m.index > last) parent.append(document.createTextNode(text.slice(last, m.index)));
    if (m[1] !== undefined) {
      parent.append(el("code", "", m[2].trim()));
    } else if (m[3] !== undefined) {
      parent.append(citeChip(Number(m[3]), sources));
    } else {
      parent.append(el("strong", "", m[4] !== undefined ? m[4] : m[5]));
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
}

function codeBlock(code) {
  const wrap = el("div", "codeblock");
  const pre = el("pre");
  pre.append(el("code", "", code));
  const btn = el("button", "copy", "Copy");
  btn.type = "button";
  btn.setAttribute("aria-label", "Copy code");
  btn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(code);
      btn.textContent = "Copied";
    } catch (e) {
      btn.textContent = "Copy failed";
    }
    setTimeout(() => { btn.textContent = "Copy"; }, 1500);
  };
  wrap.append(pre, btn);
  return wrap;
}

const FENCE = /^\s*(```|~~~)\s*([\w+-]*)\s*$/;

function renderMarkdown(text, sources) {
  const root = el("div", "md");
  const lines = String(text).replace(/\r\n?/g, "\n").split("\n");
  let i = 0;
  let para = [];
  const flushPara = () => {
    if (!para.length) return;
    const p = el("p");
    inline(para.join("\n"), p, sources);
    root.append(p);
    para = [];
  };
  while (i < lines.length) {
    const line = lines[i];
    const fence = line.match(FENCE);
    if (fence) {
      flushPara();
      const buf = [];
      i++;
      while (i < lines.length && !new RegExp("^\\s*" + fence[1] + "\\s*$").test(lines[i])) buf.push(lines[i++]);
      i++; // closing fence, if any
      root.append(codeBlock(buf.join("\n")));
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?[\s:|-]*-[\s:|-]*\|?\s*$/.test(lines[i + 1])) {
      flushPara();
      const cells = (l) => l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
      const table = el("table", "mdtable");
      const hr = el("tr");
      for (const c of cells(line)) { const th = el("th"); inline(c, th, sources); hr.append(th); }
      const thead = el("thead"); thead.append(hr); table.append(thead);
      const tb = el("tbody");
      i += 2;
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) {
        const tr = el("tr");
        for (const c of cells(lines[i])) { const td = el("td"); inline(c, td, sources); tr.append(td); }
        tb.append(tr);
        i++;
      }
      table.append(tb);
      const wrap = el("div", "tablewrap");
      wrap.append(table);
      root.append(wrap);
      continue;
    }
    const h = line.match(/^\s{0,3}(#{1,4})\s+(.*?)\s*#*\s*$/);
    if (h) {
      flushPara();
      const node = el("h" + Math.min(4, h[1].length + 1));
      inline(h[2], node, sources);
      root.append(node);
      i++;
      continue;
    }
    const li = line.match(/^\s*([-*+]|\d{1,3}[.)])\s+(.*)$/);
    if (li) {
      flushPara();
      const ordered = /\d/.test(li[1]);
      const list = el(ordered ? "ol" : "ul");
      while (i < lines.length) {
        const m = lines[i].match(/^\s*([-*+]|\d{1,3}[.)])\s+(.*)$/);
        if (!m || /\d/.test(m[1]) !== ordered) break;
        const item = el("li");
        inline(m[2], item, sources);
        // indented continuation lines belong to the same item
        while (i + 1 < lines.length && /^\s{2,}\S/.test(lines[i + 1]) && !/^\s*([-*+]|\d{1,3}[.)])\s+/.test(lines[i + 1])) {
          item.append(document.createTextNode(" "));
          inline(lines[++i].trim(), item, sources);
        }
        list.append(item);
        i++;
      }
      root.append(list);
      continue;
    }
    if (!line.trim()) { flushPara(); i++; continue; }
    para.push(line);
    i++;
  }
  flushPara();
  return root;
}

// ---------- sources ----------

const CORPORA = ["action", "cmd", "live", "prod", "upload", "sys", "kdocs", "man", "src"];

function renderSources(list, msgId) {
  const d = el("details", "sources");
  d.append(el("summary", "", "Sources (" + list.length + ")"));
  const ol = el("ol");
  for (const s of list) {
    const li = el("li");
    li.value = s.n;
    li.id = msgId + "-src-" + s.n;
    const corpus = CORPORA.includes(s.corpus) ? s.corpus : "other";
    li.append(el("span", "tag " + corpus, s.corpus));
    const label = String(s.label || "");
    if (s.corpus === "action") {
      const m = label.match(/^(.*) \(action, (.*)\)$/);
      li.append(el("code", "", m ? m[1] : label));
      if (m) li.append(document.createTextNode(" (action, " + m[2] + ")"));
    } else if (s.corpus === "cmd") {
      const m = label.match(/^(.*) \(cmd, ran (.*)\)$/);
      li.append(el("code", "", m ? m[1] : label));
      if (m) li.append(document.createTextNode(" (cmd, ran " + m[2] + ")"));
    } else if (s.url && String(s.url).startsWith("https://")) {
      const a = el("a", "", label);
      a.href = s.url; a.target = "_blank"; a.rel = "noopener noreferrer";
      li.append(a);
    } else {
      li.append(document.createTextNode(label));
    }
    ol.append(li);
  }
  d.append(ol);
  return d;
}

function showSource(msgNode, n) {
  const d = msgNode.querySelector("details.sources");
  if (!d) return;
  d.open = true;
  const li = d.querySelector('li[value="' + Number(n) + '"]');
  if (!li) return;
  for (const x of d.querySelectorAll("li.hl")) x.classList.remove("hl");
  li.classList.add("hl");
  li.scrollIntoView({ block: "nearest", behavior: "smooth" });
}


// ---------- action proposals ----------

function renderProposals(list) {
  const wrap = el("div", "proposals");
  for (const p of list) {
    const card = el("div", "action-card" + (p.status === "done" ? " done" : p.status === "dismissed" ? " dismissed" : ""));
    const head = el("div", "action-head");
    head.append(el("span", "action-title", p.title || p.action_id));
    const risk = ["low", "medium", "high"].includes(p.risk) ? p.risk : "medium";
    head.append(el("span", "risk " + risk, risk + " risk"));
    card.append(head);
    if (p.why) card.append(el("p", "action-why", p.why));
    const argvText = Array.isArray(p.argv) ? p.argv.join(" ") : String(p.action_id || "");
    card.append(el("pre", "action-argv", "$ " + argvText));
    const btns = el("div", "action-btns");
    if (p.status === "done") {
      btns.append(el("span", "action-status", p.resultText || "Completed."));
    } else if (p.status === "dismissed") {
      btns.append(el("span", "action-status", "Dismissed."));
    } else if (p.status === "running") {
      const b = el("button", "btn primary", "Running…");
      b.type = "button"; b.disabled = true;
      btns.append(b);
    } else {
      const runBtn = el("button", "btn primary", "Run");
      runBtn.type = "button";
      runBtn.onclick = () => runProposal(p);
      const disBtn = el("button", "btn ghost", "Dismiss");
      disBtn.type = "button";
      disBtn.onclick = () => { p.status = "dismissed"; render(); };
      btns.append(runBtn, disBtn);
    }
    card.append(btns);
    wrap.append(card);
  }
  return wrap;
}

async function runProposal(p) {
  if (p.status === "running" || p.status === "done" || !state.admin) return;
  const epoch = state.epoch;
  const chat = state.chat || 0;
  p.status = "running";
  render();
  try {
    let d = await api("action", { nonce: p.nonce });
    if (d.status === "started" && d.job) {
      const job = d.job;
      const deadline = Date.now() + 360000;
      while (true) {
        await new Promise(resolve => setTimeout(resolve, 3000));
        if (epoch !== state.epoch || chat !== (state.chat || 0) || !state.admin) return;
        let status;
        try {
          status = await api("action/status", { job });
        } catch (e) {
          const transient = !e.status || e.status === 429 || e.status === 502 || e.status === 504;
          if (!transient || Date.now() >= deadline) throw e;
          continue;
        }
        if (status.status === "done") {
          if (status.code !== 200) {
            const e = new Error(status.result.error || "Action failed.");
            e.status = status.code;
            e.retryable = status.result.retryable === true;
            throw e;
          }
          d = status.result;
          break;
        }
        if (Date.now() >= deadline) {
          throw new Error("Still waiting for certbot. Check the audit log before trying again.");
        }
      }
    }
    if (epoch !== state.epoch || chat !== (state.chat || 0) || !state.admin) return;
    p.status = "done";
    p.resultText = "Exit " + d.exit_code + " (" + d.duration_ms + " ms)";
    const text = "Action `" + d.action_id + "` finished with exit code **" + d.exit_code + "** (" + d.duration_ms + " ms):\n\n```\n" + String(d.output || "(no output)") + "\n```";
    const msg = {
      role: "assistant",
      text,
      admin: true,
      sources: d.source ? [d.source] : [],
      proposals: Array.isArray(d.proposals) && d.proposals.length ? d.proposals : undefined,
    };
    state.messages.push(msg);
  } catch (e) {
    if (epoch !== state.epoch || chat !== (state.chat || 0)) return;
    if (e.retryable) {
      p.status = "retry";
      p.resultText = e.message;
      state.messages.push({ role: "system", text: e.message, admin: true });
      return;
    }
    p.status = "done";
    p.resultText = "Blocked/failed: " + e.message;
    state.messages.push({ role: "system", text: "Action failed: " + e.message, admin: true });
  } finally {
    render();
    scrollToEnd();
  }
}

// ---------- messages ----------

function messageNode(m, idx) {
  const id = "m" + idx;
  const row = el("div", "msg " + m.role);
  if (m.role === "user") {
    row.append(el("div", "bubble", m.text));
    return row;
  }
  if (m.role === "system") {
    const b = el("div", "bubble", m.text);
    b.setAttribute("role", "status");
    row.append(b);
    return row;
  }
  row.append(el("div", "avatar", ">_"));
  const b = el("div", "bubble");
  if (m.pending) {
    const t = el("div", "typing");
    t.setAttribute("aria-label", "Thinking");
    t.append(el("span"), el("span"), el("span"));
    b.append(t);
  } else {
    b.append(renderMarkdown(m.text, m.sources));
    if (m.searchQuery) b.append(el("div", "searchq", "Searching for: " + m.searchQuery));
    if (m.proposals && m.proposals.length && state.admin) b.append(renderProposals(m.proposals));
    if (m.sources && m.sources.length) b.append(renderSources(m.sources, id));
  }
  row.append(b);
  row.dataset.id = id;
  b.addEventListener("click", (e) => {
    const c = e.target.closest && e.target.closest("button.cite");
    if (c) showSource(row, c.dataset.n);
  });
  return row;
}

function render() {
  const box = $("messages");
  box.replaceChildren();
  state.messages.forEach((m, i) => {
    if (isAdminMessage(m) && !state.admin) return;
    box.append(messageNode(m, i));
  });
  $("empty").hidden = state.messages.length > 0;
}

function scrollToEnd() {
  const s = $("scroll");
  s.scrollTop = s.scrollHeight;
}

function addSystem(text) {
  state.messages.push({ role: "system", text });
  render(); save(); scrollToEnd();
}

// ---------- asking ----------

function grow() {
  const q = $("q");
  const max = Math.floor(window.innerHeight * 0.4);
  q.style.minHeight = "0";
  q.style.height = "0";
  // Chrome can omit the bottom padding from a textarea's scrollHeight.
  const content = q.scrollHeight + parseFloat(getComputedStyle(q).paddingBottom);
  q.style.minHeight = "";
  const height = Math.min(Math.max(content, 78), max);
  q.style.height = height + "px";
  q.style.overflowY = content > max ? "auto" : "hidden";
}

function focusComposer() {
  $("q").focus({ preventScroll: true });
}

async function ask(text) {
  const q = (text !== undefined ? text : $("q").value).trim();
  if (!q || state.busy) return;
  if (q.toLowerCase() === "/explore") {
    $("q").value = "";
    grow();
    openExplore();
    return;
  }
  state.busy = true;
  await initialStatus;
  if (logoutRequest) await logoutRequest;
  if (resetRequest) await resetRequest;
  $("send").disabled = true;
  $("q").value = "";
  grow();
  const epoch = state.epoch;
  const chat = state.chat || 0;
  const askedAsAdmin = state.admin;
  const userMsg = { role: "user", text: q, admin: askedAsAdmin };
  state.messages.push(userMsg);
  const pending = { role: "assistant", text: "", pending: true, admin: askedAsAdmin };
  state.messages.push(pending);
  render(); scrollToEnd();
  try {
    const d = await api("ask", { q });
    if (chat !== (state.chat || 0)) return;
    if (typeof d.remaining === "number") setQuota(d.remaining);
    const sources = Array.isArray(d.sources) ? d.sources : [];
    const adminAnswer = askedAsAdmin || state.admin || hasPrivateSources({ sources });
    if (epoch !== state.epoch || (adminAnswer && !state.admin)) {
      // The session changed while waiting: discard the answer instead of showing it.
      state.messages = state.messages.filter((m) => m !== pending);
      if (epoch !== state.epoch || adminAnswer) {
        state.messages.push({ role: "system", text: "The answer was discarded because the admin session changed." });
      }
    } else {
      pending.pending = false;
      pending.admin = adminAnswer;
      pending.text = String(d.answer || "");
      pending.sources = sources;
      if (Array.isArray(d.proposals) && d.proposals.length && state.admin) {
        pending.proposals = d.proposals;
      }
      if (adminAnswer) userMsg.admin = true;
      if (typeof d.search_query === "string" && d.search_query && d.search_query !== q) {
        pending.searchQuery = d.search_query;
      }
    }
  } catch (e) {
    if (chat !== (state.chat || 0)) return;
    state.messages = state.messages.filter((m) => m !== pending);
    if (epoch !== state.epoch) {
      state.messages.push({ role: "system", text: "The request ended because the admin session changed." });
      return;
    }
    let msg = e.message;
    if (e.status === 429) msg = "Limit reached: " + e.message;
    if (e.status === 503) msg = "The server is busy. Please try again in a moment.";
    state.messages.push({ role: "system", text: msg });
  } finally {
    state.busy = false;
    $("send").disabled = false;
    render(); save(); scrollToEnd();
    focusComposer();
  }
}

function setQuota(n) {
  $("quota").textContent = n + " question" + (n === 1 ? "" : "s") + " left today";
}

// ---------- status, admin ----------

function applyStatus(d) {
  const wasAdmin = state.admin;
  state.admin = d.admin === true;
  if (!state.admin) clearAdmin(wasAdmin || state.messages.some(isAdminMessage));
  state.adminEnabled = !!d.admin_enabled;
  state.files = Array.isArray(d.files) ? d.files : [];
  if (typeof d.remaining === "number") setQuota(d.remaining);
  $("adminbtn").classList.toggle("admin", state.admin);
  $("adminlabel").textContent = state.admin ? "Admin" : "Public";
  $("livegroup").hidden = !state.admin;
  $("livehint").hidden = state.admin;
  $("loginform").hidden = state.admin || !state.adminEnabled;
  $("logout").hidden = !state.admin;
  $("adminhelp").textContent = state.admin
    ? "You are logged in as admin. Live server data and command output can be cited."
    : (state.adminEnabled ? "Admins can also search this server's live, redacted logs, configs, health and command output."
                          : "Admin login is not configured.");
  renderChips();
}

async function refresh() {
  const seq = ++state.statusSeq;
  const epoch = state.epoch;
  try {
    const d = await api("status");
    // ignore a status reply that is older than a newer request or a logout
    if (seq !== state.statusSeq || epoch !== state.epoch) return;
    applyStatus(d);
  } catch (e) {
    // fail closed: remove admin content if the session cannot be confirmed
    if (seq !== state.statusSeq || epoch !== state.epoch) return;
    if (state.admin || state.messages.some(isAdminMessage)) {
      applyStatus({ admin: false, admin_enabled: state.adminEnabled, files: state.files });
    }
  }
}

function setPop(open) {
  $("adminpop").hidden = !open;
  $("adminbtn").setAttribute("aria-expanded", String(open));
  if (open && !$("loginform").hidden) $("pw").focus();
}

// ---------- uploads ----------

function renderChips() {
  const box = $("chips");
  box.replaceChildren();
  for (const name of state.files) {
    const chip = el("span", "chip");
    chip.append(el("span", "name", name));
    const x = el("button", "", "\u00d7");
    x.type = "button";
    x.setAttribute("aria-label", "Remove attachment " + name);
    x.title = state.files.length > 1 ? "Remove all attachments" : "Remove attachment";
    x.onclick = clearUploads;
    chip.append(x);
    box.append(chip);
  }
}

async function clearUploads() {
  try {
    await api("upload/clear", {});
    state.files = [];
    renderChips();
  } catch (e) { addSystem(e.message); }
}

async function upload(f) {
  if (!f) return;
  if (f.size > 1000000) { addSystem("File too large (max 1 MB)."); return; }
  try {
    const text = await f.text();
    const d = await api("upload", { name: f.name, text });
    state.files = d.files || [];
    renderChips();
  } catch (e) { addSystem("Upload failed: " + e.message); }
}

// ---------- theme ----------

function isDark() {
  const t = document.documentElement.dataset.theme;
  if (t) return t === "dark";
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function updateThemeButton() {
  $("theme").setAttribute("aria-label", isDark() ? "Switch to light theme" : "Switch to dark theme");
}

// ---------- wiring ----------

$("composer").addEventListener("submit", (e) => { e.preventDefault(); ask(); });
$("q").addEventListener("input", grow);
$("q").addEventListener("paste", () => setTimeout(grow, 0));
window.addEventListener("resize", grow);
const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent;
const sendShortcut = /Mac|iPhone|iPad|iPod/i.test(platform) ? "⌘↵" : "Ctrl+Enter";
$("sendhint").textContent = "Enter for a new line, " + sendShortcut + " to send.";
$("send").title = "Send (" + sendShortcut + ")";

$("q").addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  if (e.isComposing || e.keyCode === 229) return;
  if ($("q").value.trim().toLowerCase() === "/explore" && !e.shiftKey) {
    e.preventDefault();
    ask("/explore");
    return;
  }
  if (e.metaKey || e.ctrlKey) {
    e.preventDefault();
    ask();
  }
});
for (const b of document.querySelectorAll(".cards button")) {
  b.onclick = () => {
    if (state.busy) return;
    $("q").value = b.textContent;
    grow();
    ask(b.textContent);
  };
}
let resetRequest = null;
$("newchat").onclick = async () => {
  if (resetRequest) return resetRequest;
  resetRequest = (async () => {
    try {
      await api("chat/reset", {});
      state.chat = (state.chat || 0) + 1;
      state.messages = [];
      try { sessionStorage.removeItem(STORE); } catch (e) {}
      render();
      focusComposer();
    } catch (e) {
      addSystem("Could not start a new chat: " + e.message);
    } finally {
      resetRequest = null;
    }
  })();
  await resetRequest;
};
$("attach").onclick = () => $("file").click();
$("file").onchange = () => { const f = $("file").files[0]; $("file").value = ""; upload(f); };

$("adminbtn").onclick = (e) => { e.stopPropagation(); setPop($("adminpop").hidden); };
$("adminpop").addEventListener("click", (e) => e.stopPropagation());
document.addEventListener("click", () => setPop(false));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { setPop(false); setExplore(false); } });

// ---------- explore ----------

let exploreData = null;

function setExplore(open) {
  const bg = $("explore-backdrop");
  if (!bg) return;
  bg.hidden = !open;
  if (open) {
    $("explore-search").value = "";
    $("explore-search").focus();
  }
}

async function openExplore() {
  setPop(false);
  setExplore(true);
  $("explore-body").replaceChildren(el("p", "muted", "Loading…"));
  try {
    exploreData = await api("explore");
    renderExplore("");
  } catch (e) {
    $("explore-body").replaceChildren(el("p", "muted", "Could not load Explore: " + e.message));
  }
}

function fillDraft(text) {
  $("q").value = text;
  setExplore(false);
  grow();
  focusComposer();
}

function renderExplore(query) {
  const body = $("explore-body");
  body.replaceChildren();
  if (!exploreData) return;
  const q = String(query || "").trim().toLowerCase();
  const match = (...parts) => !q || parts.join(" ").toLowerCase().includes(q);

  const addGroup = (title, items) => {
    if (!items.length) return;
    const sec = el("section", "explore-group");
    sec.append(el("h3", "", title));
    const list = el("div", "explore-list");
    for (const node of items) list.append(node);
    sec.append(list);
    body.append(sec);
  };

  // Public corpora
  const pubItems = [];
  for (const c of exploreData.public_corpora || []) {
    const exs = (c.examples || []).filter((e) => match(c.id, c.title, c.description, e));
    if (!match(c.id, c.title, c.description) && !exs.length) continue;
    const item = el("div", "explore-item");
    const head = el("div", "explore-item-head");
    head.append(el("span", "explore-item-title", c.title));
    head.append(el("span", "tag " + (CORPORA.includes(c.id) ? c.id : "other"), c.id));
    item.append(head, el("p", "explore-item-desc", c.description));
    const exWrap = el("div", "explore-examples");
    for (const ex of (exs.length ? exs : c.examples || [])) {
      const b = el("button", "explore-ex", ex);
      b.type = "button";
      b.onclick = () => fillDraft(ex);
      exWrap.append(b);
    }
    item.append(exWrap);
    pubItems.push(item);
  }
  addGroup("Public corpora", pubItems);

  // Kernel Lens
  if (exploreData.lens && match(exploreData.lens.title, exploreData.lens.description, "kernel lens")) {
    const item = el("div", "explore-item");
    const head = el("div", "explore-item-head");
    head.append(el("span", "explore-item-title", exploreData.lens.title));
    const a = el("a", "btn ghost", "Open Kernel Lens →");
    a.href = exploreData.lens.url || "lens";
    head.append(a);
    item.append(head, el("p", "explore-item-desc", exploreData.lens.description));
    addGroup("Interactive lab", [item]);
  }

  // Admin read checks
  if (exploreData.admin && Array.isArray(exploreData.admin_reads)) {
    const readItems = [];
    for (const r of exploreData.admin_reads) {
      const exs = (r.examples || []).filter((e) => match(r.id, r.title, r.description, (r.args || []).join(" "), e));
      if (!match(r.id, r.title, r.description, (r.args || []).join(" ")) && !exs.length) continue;
      const item = el("div", "explore-item");
      const head = el("div", "explore-item-head");
      head.append(el("span", "explore-item-title", r.title + " (" + r.id + ")"));
      head.append(el("span", "tag cmd", "cmd"));
      item.append(head, el("p", "explore-item-desc", r.description));
      if (r.args && r.args.length) item.append(el("div", "explore-args", "Args: " + r.args.join(", ")));
      const exWrap = el("div", "explore-examples");
      for (const ex of (exs.length ? exs : r.examples || [])) {
        const b = el("button", "explore-ex", ex);
        b.type = "button";
        b.onclick = () => fillDraft(ex);
        exWrap.append(b);
      }
      item.append(exWrap);
      readItems.push(item);
    }
    addGroup("Admin read checks", readItems);
  }

  // Admin actions
  if (exploreData.admin && Array.isArray(exploreData.admin_actions)) {
    const actItems = [];
    for (const a of exploreData.admin_actions) {
      const argNames = Object.keys(a.args || {});
      const exs = (a.examples || []).filter((e) => match(a.id, a.title, a.description, a.risk, argNames.join(" "), e));
      if (!match(a.id, a.title, a.description, a.risk, argNames.join(" ")) && !exs.length) continue;
      const item = el("div", "explore-item");
      const head = el("div", "explore-item-head");
      head.append(el("span", "explore-item-title", a.title + " (" + a.id + ")"));
      const risk = ["low", "medium", "high"].includes(a.risk) ? a.risk : "medium";
      head.append(el("span", "risk " + risk, risk + " risk"));
      item.append(head, el("p", "explore-item-desc", a.description));
      if (argNames.length) {
        const argDesc = argNames.map((k) => {
          const spec = a.args[k];
          if (spec.values) return k + ": " + spec.values.join(" | ");
          if (spec.min !== undefined) return k + ": " + spec.min + ".." + spec.max;
          return k + ": " + spec.type;
        }).join("  ·  ");
        item.append(el("div", "explore-args", "Args: " + argDesc));
      }
      const exWrap = el("div", "explore-examples");
      for (const ex of (exs.length ? exs : a.examples || [])) {
        const b = el("button", "explore-ex", ex);
        b.type = "button";
        b.onclick = () => fillDraft(ex);
        exWrap.append(b);
      }
      item.append(exWrap);
      actItems.push(item);
    }
    addGroup("Admin actions (confirm before running)", actItems);
  }

  if (!body.children.length) {
    body.append(el("p", "muted", "No matching corpora, checks, or actions."));
  }
}

$("explorebtn").onclick = () => openExplore();
$("explore-close").onclick = () => setExplore(false);
$("explore-backdrop").addEventListener("click", (e) => {
  if (e.target === $("explore-backdrop")) setExplore(false);
});
$("explore-search").addEventListener("input", (e) => renderExplore(e.target.value));

$("loginform").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("adminmsg").textContent = "";
  try {
    await api("login", { password: $("pw").value });
    $("pw").value = "";
    await refresh();
    setPop(false);
  } catch (err) {
    $("adminmsg").textContent = err.status === 403 ? "Wrong password." : err.message;
  }
});
let logoutRequest = null;
$("logout").onclick = async () => {
  // Clear the page and storage first, even if the logout request fails.
  state.epoch++;
  state.statusSeq++;
  applyStatus({ admin: false, admin_enabled: state.adminEnabled, files: state.files });
  clearAdmin(false);
  exploreData = null;
  setExplore(false);
  render();
  setPop(false);
  logoutRequest = (async () => {
    try {
      await api("logout", {});
    } catch (e) {
      addSystem("Logout failed: " + e.message);
    } finally {
      logoutRequest = null;
    }
  })();
  await logoutRequest;
  await refresh();
};

let initialStatus = Promise.resolve();

$("theme").onclick = () => {
  const next = isDark() ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("rag_theme", next); } catch (e) {}
  updateThemeButton();
};
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", updateThemeButton);

// Kernel Lens offers a draft for the selected experiment. Never auto-submit it.
const lensDrafts = new Map([
  ["#lens-mem", "How does Linux handle the first write to a private anonymous mmap? Explain mincore and MADV_DONTNEED."],
  ["#lens-pipe", "Why can epoll_wait return no new EPOLLET event when a pipe still contains unread bytes?"],
  ["#lens-sched", "How does sched_setaffinity affect two runnable threads on one CPU? What does /proc/pid/schedstat measure?"],
  ["#lens-file", "How do dup and open affect file offsets, and why does read still work after unlink?"],
  ["#lens-tcp", "Why can a TCP server send a reply after its peer calls shutdown with SHUT_WR?"],
]);
load();
render();
if (lensDrafts.has(location.hash)) $("q").value = lensDrafts.get(location.hash);
grow();
updateThemeButton();
initialStatus = refresh();

if (!window.matchMedia("(pointer: coarse)").matches) focusComposer();

// Recheck the session when the tab is shown again, in case it expired.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && !logoutRequest) refresh();
});
window.addEventListener("pageshow", (e) => { if (e.persisted) refresh(); });
