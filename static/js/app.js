/* Lavalink Conformity — vanilla JS frontend (no build step, no CDN). */
"use strict";

const state = {
  audit: null,        // last /api/audit payload
  status: null,
  sev: "all",
  showAcked: false,
  view: "topo",
  selNode: null,
  layout: null,       // computed topology layout keyed by node id
};

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "show" + (err ? " err" : "");
  clearTimeout(t._h);
  t._h = setTimeout(() => (t.className = ""), 4200);
}

/* ---------------- api ---------------- */
async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers);
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).hint || detail; } catch (e) { /* noop */ }
    throw new Error(detail);
  }
  return res.json();
}

/* ---------------- boot ---------------- */
function showLoading(msg, failed = false) {
  const el = $("#loading");
  el.hidden = false;
  el.classList.toggle("failed", failed);
  $("#loading-msg").textContent = msg;
}

function hideLoading() {
  $("#loading").hidden = true;
}

async function init() {
  showLoading("Loading network state…");
  try {
    state.status = await api("/api/status");
    if (state.status.source === "live") {
      showLoading("Collecting live state from UISP and the routers — " +
        "first load can take ~15 seconds…");
    }
    state.audit = await api("/api/audit");
    renderAll();
    hideLoading();
  } catch (e) {
    showLoading("Load failed: " + e.message, true);
    toast("Load failed: " + e.message, true);
  }
}

function renderAll() {
  renderStats();
  renderFindings();
  renderPools();
  renderHealth();
  renderTopology();
  renderIpam();
  renderFoot();
}

/* ---------------- stats + foot ---------------- */
function renderStats() {
  const s = state.audit.stats;
  $("#stat-routers").textContent = s.routers;
  $("#stat-findings").textContent = s.findings;
  const crit = $("#stat-crit");
  crit.textContent = s.crit;
  crit.className = "stat-num " + (s.crit ? "bad" : "ok");
  const ro = $("#stat-rogues");
  ro.textContent = s.rogues;
  ro.className = "stat-num " + (s.rogues ? "bad" : "ok");
}

function renderFoot() {
  const badge = $("#src-badge");
  badge.textContent = state.audit.source === "live" ? "live" : "snapshot";
  badge.className = state.audit.source === "live" ? "live" : "";
  let label = state.audit.ts || "";
  if (state.audit.age_s != null) {
    const m = Math.round(state.audit.age_s / 60);
    label += m < 1 ? " (just collected)" : ` (${m} min ago)`;
  }
  if (state.audit.live_error) label += " — live collection failed, showing last snapshot";
  $("#ts-label").textContent = label;
}

/* ---------------- findings ---------------- */
function renderFindings() {
  const list = $("#findings-list");
  const acks = state.audit.acks || {};
  let items = state.audit.findings;
  if (state.sev !== "all") items = items.filter((f) => f.severity === state.sev);
  if (!state.showAcked) items = items.filter((f) => !acks[f.id]);
  if (!items.length) {
    list.innerHTML = `<div class="empty-note">No findings — the network conforms. 🎉</div>`;
    return;
  }
  list.innerHTML = items.map((f) => {
    const acked = !!acks[f.id];
    return `
    <div class="finding ${acked ? "acked" : ""}" data-id="${esc(f.id)}">
      <div class="finding-head">
        <span class="sev-badge sev-${f.severity}">${f.severity}</span>
        <span class="finding-title">${esc(f.title)}</span>
        <span class="kind-tag">${esc(f.kind)}</span>
      </div>
      <div class="finding-body">
        <div class="finding-detail">${esc(f.detail)}</div>
        <div class="proposal-label">evidence</div>
        <pre>${esc(JSON.stringify(f.evidence, null, 1))}</pre>
        ${f.proposal ? `<div class="proposal-label">proposed remediation (review before applying)</div>
        <pre class="proposal">${esc(f.proposal)}</pre>` : ""}
        <div class="finding-actions">
          ${f.kind === "unreachable" ? `<button class="mini-btn retry-btn" data-router="${esc(f.router)}">retry collection</button>` : ""}
          ${f.proposal ? `<button class="mini-btn copy-btn">copy commands</button>` : ""}
          ${f.router ? `<button class="mini-btn locate-btn" data-router="${esc(f.router)}">show on map</button>` : ""}
          <button class="mini-btn ack-btn">${acked ? "un-ack" : "acknowledge"}</button>
        </div>
      </div>
    </div>`;
  }).join("");

  list.querySelectorAll(".finding-head").forEach((el) =>
    el.addEventListener("click", () => el.parentElement.classList.toggle("open")));
  list.querySelectorAll(".copy-btn").forEach((el) =>
    el.addEventListener("click", (ev) => {
      const pre = ev.target.closest(".finding-body").querySelector("pre.proposal");
      navigator.clipboard.writeText(pre.textContent).then(() => toast("Commands copied"));
    }));
  list.querySelectorAll(".locate-btn").forEach((el) =>
    el.addEventListener("click", (ev) => {
      setView("topo");
      selectNode(ev.target.dataset.router);
    }));
  list.querySelectorAll(".retry-btn").forEach((el) =>
    el.addEventListener("click", (ev) => retryRouter(ev.target.dataset.router, ev.target)));
  list.querySelectorAll(".ack-btn").forEach((el) =>
    el.addEventListener("click", async (ev) => {
      const id = ev.target.closest(".finding").dataset.id;
      const acked = !!(state.audit.acks || {})[id];
      try {
        state.audit.acks = await api("/api/acks", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id, ack: !acked }),
        });
        renderFindings();
        toast(acked ? "Un-acknowledged" : "Acknowledged");
      } catch (e) { toast(e.message, true); }
    }));
}

async function retryRouter(id, btn) {
  const label = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "collecting…"; }
  try {
    const res = await api(`/api/router/${encodeURIComponent(id)}/recollect`,
      { method: "POST" });
    state.audit = res.audit;
    renderAll();
    toast(res.reachable
      ? `${res.router} is reachable — audit updated`
      : `${res.router} still unreachable: ${res.error}`, !res.reachable);
  } catch (e) {
    toast("Retry failed: " + e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

/* ---------------- pools tab ---------------- */
function renderPools() {
  const el = $("#pools-list");
  const blocks = state.audit.blocks || [];
  if (!blocks.length) {
    el.innerHTML = `<div class="empty-note">No blocks declared yet.<br>
      Declare the address space you own in
      <span class="mono">config/prefixes.yaml</span>, or register discovered
      space from the Health tab. Subnets inside a block are discovered
      automatically.</div>`;
    return;
  }
  let lastGroup = null;
  el.innerHTML = blocks.map((b, i) => {
    const alloc = b.size ? Math.round((b.allocated / b.size) * 100) : 0;
    const cls = alloc > 90 ? "full" : alloc > 70 ? "hot" : "";
    const group = b.kind === "public" ? "public" : "private (rfc1918)";
    const header = group !== lastGroup
      ? `<div class="pool-group-label">${group}</div>` : "";
    lastGroup = group;
    return `${header}
    <div class="pool-card" data-block="${i}">
      <div class="pool-head">
        <span class="pool-prefix">${esc(b.prefix)}</span>
        <span class="pool-kind ${b.kind}">${b.kind}</span>
      </div>
      <div class="pool-note">${esc(b.note || "")}</div>
      <div class="util-bar"><div class="util-fill ${cls}" style="width:${alloc}%"></div></div>
      <div class="pool-nums">${b.subnets.length} subnet${b.subnets.length === 1 ? "" : "s"}
        · ${alloc}% allocated · ${b.used} hosts in use</div>
    </div>`;
  }).join("");
  el.querySelectorAll(".pool-card").forEach((c) =>
    c.addEventListener("click", () => {
      setView("ipam");
      const target = document.querySelectorAll(".ipam-block")[+c.dataset.block];
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    }));
}

/* ---------------- health tab ---------------- */
function renderHealth() {
  const routers = state.audit.topology.nodes.filter(
    (n) => n.type === "core" || n.type === "distribution");
  const unreg = state.audit.unregistered_subnets || {};
  const rows = routers.map((r) => `
    <div class="health-row">
      <span class="dot ${!r.reachable ? "bad" : r.severity === "crit" ? "bad" : r.severity ? "warn" : "ok"}"></span>
      <span>${esc(r.name)}</span>
      <span class="dim mono">${esc(r.ip || "")}</span>
      <span class="dim" style="margin-left:auto">${r.findings ? r.findings + " finding" + (r.findings > 1 ? "s" : "") : "clean"}</span>
    </div>`).join("");
  const unregRows = Object.entries(unreg).map(([net, where]) => {
    const suggested = suggestKind(net);
    const btns = ["public", "private", "ignore"].map((k) =>
      `<button class="mini-btn reg-btn ${k === suggested ? "suggest" : ""}"
        data-net="${esc(net)}" data-kind="${k}"
        data-where="${esc(where[0] || "")}">${k}</button>`).join("");
    return `
    <div class="unreg-item">
      <div class="health-row" style="border-bottom:none">
        <span class="dot warn"></span>
        <span class="mono">${esc(net)}</span>
        <span class="dim" style="margin-left:auto">${esc(where.join(", "))}</span>
      </div>
      <div class="unreg-actions"><span class="dim">declare block as</span>${btns}</div>
    </div>`;
  }).join("");
  const hidden = state.audit.hidden || [];
  const hiddenRows = hidden.map((p) => `
    <div class="health-row">
      <span class="dot"></span>
      <span class="mono dim">${esc(p)}</span>
      <button class="mini-btn unhide-btn" data-prefix="${esc(p)}"
              style="margin-left:auto">unhide</button>
    </div>`).join("");

  $("#health-body").innerHTML = `
    <div class="health-section"><h3>Routers</h3>${rows}</div>
    <div class="health-section"><h3>Unregistered subnets</h3>
      ${unregRows || '<div class="empty-note">everything observed is in the registry</div>'}
    </div>
    ${hidden.length ? `<div class="health-section">
      <h3>Hidden from the map (${hidden.length})</h3>${hiddenRows}</div>` : ""}
    <div class="health-section" id="unreg-section"><h3>Registry</h3>
      <div class="health-row"><span class="dot ${state.audit.registry_empty ? "warn" : "ok"}"></span>
        <span>${state.audit.registry_empty
          ? "empty — draft one from discovery: <span class='mono'>GET /api/registry/draft</span>"
          : esc(state.status.registry_file)}</span></div>
      <div class="health-row"><span class="dot ${state.status.probes_enabled ? "ok" : "warn"}"></span>
        <span>active probes ${state.status.probes_enabled ? "enabled" : "disabled (passive checks only)"}</span></div>
    </div>`;
  document.querySelectorAll("#health-body .reg-btn").forEach((el) =>
    el.addEventListener("click", (ev) => registerSubnet(
      ev.target.dataset.net, ev.target.dataset.kind,
      ev.target.dataset.where, ev.target)));
  document.querySelectorAll("#health-body .unhide-btn").forEach((el) =>
    el.addEventListener("click", (ev) =>
      hidePrefix(ev.target.dataset.prefix, false, ev.target)));
}

function suggestKind(net) {
  return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(net)
    ? "private" : "public";
}

async function hidePrefix(prefix, hide, btn) {
  if (hide && !confirm(
      `Hide ${prefix} from the address map?\n\n` +
      "It stays in the registry and audits still check it — it just stops " +
      "cluttering the map. You can unhide it from the Health tab.")) return;
  if (btn) btn.disabled = true;
  try {
    const res = await api("/api/registry/hide", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prefix, hidden: hide }),
    });
    state.audit = res.audit;
    renderAll();
    toast(hide ? `${res.prefix} hidden from the map`
               : `${res.prefix} is visible again`);
  } catch (e) {
    toast(`Failed: ${e.message}`, true);
    if (btn) btn.disabled = false;
  }
}

async function registerSubnet(net, kind, where, btn) {
  if (btn) { btn.disabled = true; btn.textContent = "…"; }
  try {
    const res = await api("/api/registry/add", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prefix: net, kind, where }),
    });
    state.audit = res.audit;
    state.status.registry_empty = false;
    renderAll();
    toast(`${res.registered} registered as ${res.kind}`);
  } catch (e) {
    toast(`Register failed: ${e.message}`, true);
    if (btn) { btn.disabled = false; btn.textContent = kind; }
  }
}

/* ---------------- topology ---------------- */
const NODE_DIM = {
  core: { w: 158, h: 46 }, distribution: { w: 146, h: 42 },
  switch: { w: 132, h: 34 }, ap: { w: 128, h: 34 },
  relay: { w: 122, h: 32 }, customers: { w: 116, h: 30 },
};

function layoutTopology() {
  const { nodes, edges } = state.audit.topology;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const children = new Map();
  const hasParent = new Set();
  edges.forEach((e) => {
    if (!byId.has(e.from) || !byId.has(e.to)) return;
    if (!children.has(e.from)) children.set(e.from, []);
    children.get(e.from).push({ id: e.to, assumed: !!e.assumed });
    hasParent.add(e.to);
  });
  const roots = nodes.filter((n) => !hasParent.has(n.id));
  roots.sort((a) => (a.type === "core" ? -1 : 1));

  const pos = new Map();
  const ROW = 46, COL = 210;
  let leafY = 0;
  const place = (id, depth) => {
    if (pos.has(id)) return pos.get(id).y; // cycle/dup guard
    pos.set(id, { x: 0, y: 0 });
    const kids = (children.get(id) || []).map((k) => place(k.id, depth + 1));
    let y;
    if (kids.length) y = (Math.min(...kids) + Math.max(...kids)) / 2;
    else { y = leafY; leafY += ROW; }
    pos.set(id, { x: depth * COL, y });
    return y;
  };
  roots.forEach((r) => { place(r.id, 0); leafY += ROW * 0.6; });
  state.layout = { pos, children, byId };
}

function renderTopology() {
  layoutTopology();
  const svg = $("#topo");
  const { pos, children, byId } = state.layout;
  const parts = [];

  children.forEach((kids, pid) => {
    const p = pos.get(pid);
    const pd = NODE_DIM[byId.get(pid).type] || NODE_DIM.ap;
    kids.forEach((k) => {
      const kid = k.id;
      const c = pos.get(kid);
      const kd = NODE_DIM[byId.get(kid).type] || NODE_DIM.ap;
      const x1 = p.x + pd.w, y1 = p.y + pd.h / 2;
      const x2 = c.x, y2 = c.y + kd.h / 2;
      const mx = (x1 + x2) / 2;
      const hot = byId.get(kid).severity === "crit" ? " hot" : "";
      const assumed = k.assumed ? " assumed" : "";
      parts.push(`<path class="edge${hot}${assumed}" d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}"/>`);
    });
  });

  state.audit.topology.nodes.forEach((n) => {
    const p = pos.get(n.id);
    if (!p) return;
    const d = NODE_DIM[n.type] || NODE_DIM.ap;
    const sev = n.severity ? ` sev-${n.severity}` : "";
    const sel = state.selNode === n.id ? " sel" : "";
    const sub = n.type === "customers" ? "" : (n.ip || n.model || "");
    const label = n.type === "customers" ? `👥 ${esc(n.name)}` : esc(n.name);
    const badge = n.findings ? `
      <circle class="badge-bg" cx="${d.w - 2}" cy="2" r="8"/>
      <text class="badge-txt" x="${d.w - 2}" y="5" text-anchor="middle">${n.findings}</text>` : "";
    parts.push(`
    <g class="node n-${n.type}${sev}${sel}" transform="translate(${p.x},${p.y})" data-id="${esc(n.id)}">
      <rect width="${d.w}" height="${d.h}" rx="8"/>
      <text x="10" y="${sub ? d.h / 2 - 3 : d.h / 2 + 4}">${label}</text>
      ${sub ? `<text class="sub" x="10" y="${d.h / 2 + 11}">${esc(sub)}</text>` : ""}
      ${badge}
    </g>`);
  });

  svg.innerHTML = parts.join("");
  svg.querySelectorAll(".node").forEach((el) =>
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      selectNode(el.dataset.id);
    }));
  fitTopology();
}

function fitTopology() {
  const svg = $("#topo");
  const { pos, byId } = state.layout;
  let maxX = 0, maxY = 0;
  pos.forEach((p, id) => {
    const d = NODE_DIM[byId.get(id).type] || NODE_DIM.ap;
    maxX = Math.max(maxX, p.x + d.w);
    maxY = Math.max(maxY, p.y + d.h);
  });
  svg._vb = { x: -30, y: -30, w: maxX + 60, h: maxY + 60 };
  applyVB();
}

function applyVB() {
  const svg = $("#topo");
  const vb = svg._vb;
  svg.setAttribute("viewBox", `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
}

function initPanZoom() {
  const svg = $("#topo");
  let drag = null;
  svg.addEventListener("mousedown", (e) => {
    e.preventDefault(); // keep the drag from starting a text selection
    drag = { x: e.clientX, y: e.clientY, vb: Object.assign({}, svg._vb) };
    svg.classList.add("panning");
  });
  window.addEventListener("mousemove", (e) => {
    if (!drag) return;
    const scale = svg._vb.w / svg.clientWidth;
    svg._vb.x = drag.vb.x - (e.clientX - drag.x) * scale;
    svg._vb.y = drag.vb.y - (e.clientY - drag.y) * scale;
    applyVB();
  });
  window.addEventListener("mouseup", () => { drag = null; svg.classList.remove("panning"); });
  svg.addEventListener("wheel", (e) => {
    e.preventDefault();
    const vb = svg._vb;
    const factor = e.deltaY > 0 ? 1.12 : 0.89;
    const rect = svg.getBoundingClientRect();
    const px = vb.x + ((e.clientX - rect.left) / rect.width) * vb.w;
    const py = vb.y + ((e.clientY - rect.top) / rect.height) * vb.h;
    vb.x = px - (px - vb.x) * factor;
    vb.y = py - (py - vb.y) * factor;
    vb.w *= factor;
    vb.h *= factor;
    applyVB();
  }, { passive: false });
  svg.addEventListener("click", () => hideDetail());
}

function selectNode(id) {
  state.selNode = id;
  document.querySelectorAll("#topo .node").forEach((el) =>
    el.classList.toggle("sel", el.dataset.id === id));
  const n = state.layout.byId.get(id);
  if (!n) return;
  const card = $("#detail-card");
  const findings = state.audit.findings.filter((f) => f.router === id);
  const kv = (k, v) => (v ? `<div class="kv"><span class="k">${k}</span><span>${esc(v)}</span></div>` : "");
  let members = "";
  if (n.type === "customers") {
    members = `<div class="member-list">` + n.members.map((m) =>
      `<div class="kv"><span class="k mono">${esc(m.ip || "")}</span><span>${esc(m.name)}</span></div>`).join("") + `</div>`;
  }
  card.innerHTML = `
    <button class="close-btn">✕</button>
    <h2>${esc(n.name)}</h2>
    <div class="dim" style="font-size:11px;margin-bottom:8px">${esc(n.type)}</div>
    ${kv("address", n.ip)}${kv("model", n.model)}${kv("site", n.site)}
    ${"reachable" in n ? kv("status", n.reachable ? "reachable" : "UNREACHABLE") : ""}
    ${"reachable" in n && !n.reachable
      ? `<button class="mini-btn" id="card-retry" style="margin-top:6px">retry collection</button>` : ""}
    ${members}
    ${findings.length ? `<div class="detail-findings"><h3>findings here</h3>` + findings.map((f) => `
      <div class="health-row"><span class="sev-badge sev-${f.severity}">${f.severity}</span>
      <span style="font-size:11.5px">${esc(f.title)}</span></div>`).join("") + `</div>` : ""}
  `;
  card.hidden = false;
  card.querySelector(".close-btn").addEventListener("click", hideDetail);
  const retry = card.querySelector("#card-retry");
  if (retry) retry.addEventListener("click", () => retryRouter(id, retry));
}

function hideDetail() {
  state.selNode = null;
  $("#detail-card").hidden = true;
  document.querySelectorAll("#topo .node.sel").forEach((el) => el.classList.remove("sel"));
}

/* ---------------- ipam view ---------------- */
const STATE_LABELS = {
  free: "free", gateway: "gateway", static: "static", infra: "infrastructure",
  lease: "DHCP lease", active: "active (ARP only)", rogue: "ROGUE",
};

function renderSubnet(s) {
  const pct = s.size ? Math.round((s.used / s.size) * 100) : 0;
  const body = s.enumerated
    ? `<div class="addr-grid">` + s.addresses.map((a) => `
        <div class="cell c-${a.state}" data-ip="${esc(a.ip)}" data-state="${a.state}"
             data-label="${esc(a.label)}" data-mac="${esc(a.mac)}" data-router="${esc(a.router || "")}"></div>`).join("") + `</div>`
    : `<div class="addr-list">` + s.addresses.map((a) => `
        <span class="addr-pill cell c-${a.state}" data-ip="${esc(a.ip)}" data-state="${a.state}"
              data-label="${esc(a.label)}" data-mac="${esc(a.mac)}"
              data-router="${esc(a.router || "")}"
              style="aspect-ratio:auto">${esc(a.ip)}</span>`).join("") +
      `</div><div class="grant-note dim">showing ${s.addresses.length} observed of ${s.size} addresses (too large to grid)</div>`;
  const grants = s.grant_candidates.length
    ? `<div class="grant-note">free for assignment:
         ${s.grant_candidates.slice(0, 6).map((g) => `<span class="mono">${esc(g)}</span>`).join(" · ")}</div>`
    : "";
  return `
    <div class="ipam-subnet">
      <div class="ipam-subnet-head">
        <span class="subnet-prefix">${esc(s.prefix)}</span>
        <span class="subnet-kind k-${esc(s.kind)}">${esc(s.kind)}</span>
        <span class="meta">${esc(s.on.join(", "))}${s.note ? " · " + esc(s.note) : ""}</span>
        <span class="meta" style="margin-left:auto">${s.used}/${s.size} used (${pct}%)</span>
        <button class="hide-btn" data-prefix="${esc(s.prefix)}"
                title="hide ${esc(s.prefix)} from the address map">✕</button>
      </div>
      <div class="util-bar"><div class="util-fill ${pct > 90 ? "full" : pct > 70 ? "hot" : ""}" style="width:${pct}%"></div></div>
      ${body}${grants}
    </div>`;
}

function renderIpam() {
  const blocks = state.audit.blocks || [];
  if (!blocks.length) {
    $("#ipam-legend").innerHTML = "";
    $("#ipam-pools").innerHTML = `<div class="empty-note" style="padding-top:80px">
      No address blocks declared yet — declare the space you own in
      <span class="mono">config/prefixes.yaml</span>, or register discovered
      space from the Health tab. Subnets inside a block are discovered from
      the routers automatically.</div>`;
    return;
  }
  $("#ipam-legend").innerHTML = Object.entries(STATE_LABELS).map(([k, v]) => `
    <span class="legend-item"><span class="legend-swatch cell c-${k}"></span>${v}</span>`).join("");

  let lastGroup = null;
  $("#ipam-pools").innerHTML = blocks.map((b) => {
    const group = b.kind === "public" ? "Public address space"
      : "Private address space (RFC1918)";
    const header = group !== lastGroup
      ? `<h2 class="ipam-group">${group}</h2>` : "";
    lastGroup = group;
    const alloc = b.size ? Math.round((b.allocated / b.size) * 100) : 0;
    const kids = b.subnets.length
      ? b.subnets.map(renderSubnet).join("")
      : `<div class="empty-note" style="padding:14px">nothing configured inside this block yet</div>`;
    return `${header}
    <div class="ipam-block">
      <div class="ipam-block-head">
        <span class="block-prefix">${esc(b.prefix)}</span>
        <span class="pool-kind ${b.kind}">${b.kind}</span>
        <span class="meta">${esc(b.note || "")}</span>
        <span class="meta" style="margin-left:auto">${b.subnets.length}
          subnet${b.subnets.length === 1 ? "" : "s"} · ${alloc}% of block allocated
          · ${b.used} hosts in use</span>
        <button class="hide-btn" data-prefix="${esc(b.prefix)}"
                title="hide ${esc(b.prefix)} from the address map">✕</button>
      </div>
      <div class="util-bar block-bar"><div class="util-fill ${alloc > 90 ? "full" : alloc > 70 ? "hot" : ""}" style="width:${alloc}%"></div></div>
      <div class="ipam-children">${kids}</div>
    </div>`;
  }).join("");

  $("#ipam-pools").querySelectorAll(".hide-btn").forEach((el) =>
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      hidePrefix(ev.target.dataset.prefix, true, ev.target);
    }));

  const tip = $("#cell-tip");
  $("#ipam-pools").addEventListener("mousemove", (e) => {
    const c = e.target.closest("[data-ip]");
    if (!c) { tip.hidden = true; return; }
    tip.innerHTML = `<div class="tip-ip">${esc(c.dataset.ip)}</div>
      <div class="tip-sub">${STATE_LABELS[c.dataset.state] || c.dataset.state}
      ${c.dataset.label ? " · " + esc(c.dataset.label) : ""}
      ${c.dataset.mac ? "<br>" + esc(c.dataset.mac) : ""}
      ${c.dataset.router ? "<br>via " + esc(c.dataset.router) : ""}</div>`;
    tip.style.left = Math.min(e.clientX + 14, window.innerWidth - 280) + "px";
    tip.style.top = (e.clientY + 14) + "px";
    tip.hidden = false;
  });
  $("#ipam-pools").addEventListener("mouseleave", () => (tip.hidden = true));
}

/* ---------------- view + tab switching ---------------- */
function setView(v) {
  state.view = v;
  document.querySelectorAll(".view-chip").forEach((c) =>
    c.classList.toggle("active", c.dataset.view === v));
  $("#topo-view").hidden = v !== "topo";
  $("#ipam-view").hidden = v !== "ipam";
  if (v !== "topo") hideDetail();
}

function initChrome() {
  document.querySelectorAll(".tab").forEach((t) =>
    t.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((x) => x.classList.remove("active"));
      t.classList.add("active");
      $("#panel-" + t.dataset.tab).classList.add("active");
    }));
  document.querySelectorAll(".view-chip").forEach((c) =>
    c.addEventListener("click", () => setView(c.dataset.view)));
  document.querySelectorAll(".sev-filter").forEach((c) =>
    c.addEventListener("click", () => {
      document.querySelectorAll(".sev-filter").forEach((x) => x.classList.remove("active"));
      c.classList.add("active");
      state.sev = c.dataset.sev;
      renderFindings();
    }));
  $("#show-acked").addEventListener("change", (e) => {
    state.showAcked = e.target.checked;
    renderFindings();
  });
  $("#run-btn").addEventListener("click", async () => {
    const btn = $("#run-btn");
    btn.disabled = true;
    btn.textContent = "Auditing…";
    try {
      state.audit = await api("/api/audit/run", { method: "POST" });
      renderAll();
      const d = state.audit.diff || { new: [], resolved: [] };
      toast(`Audit complete — ${d.new.length} new, ${d.resolved.length} resolved`);
    } catch (e) {
      toast("Audit failed: " + e.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run audit";
    }
  });
}

initChrome();
initPanZoom();
const params = new URLSearchParams(location.search);
const urlView = params.get("view");
if (urlView === "ipam" || urlView === "topo") setView(urlView);
localStorage.removeItem("conformity-token");   // auth removed; drop the leftover
init();
