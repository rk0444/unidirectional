// Task 5.1: live dashboard. Backfills /api/v1/alerts, then follows /ws/events (Design Spec §7.3).
// All page text is set with textContent: alert fields come from the network.
const MAX_FEED = 500, MAX_HOST = 60;
const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b"];     // validated dark categorical order
const STATUS = { good: "#0aac23", warning: "#fbb315", serious: "#f18a59", critical: "#dc3c3d", neutral: "#9c9c9c" };
const SEV = { CRITICAL: "critical", HIGH: "serious", MEDIUM: "warning", LOW: "neutral", INFO: "neutral" };
const STATE = { INCIDENT: "critical", WARNING: "warning", LEGITIMATE: "good" };
const FLAGS = [["cnt_syn", "SYN"], ["cnt_ack", "ACK"], ["cnt_fin", "FIN"], ["cnt_rst", "RST"], ["cnt_psh", "PSH"]];
// Edge targets (Design Spec §6; drop rate: the 1% degraded-window rule, §7.3): [label, telemetry key, unit, limit or null, digits]
const TILES = [["CPU", "cpu_pct_of_core", "% of a core", null, 0], ["Memory (RSS)", "rss_mb", "MB", 200, 0],
  ["Parse + features", "pkt_cost_us_mean", "µs / packet", 50, 1], ["Window inference", "window_inference_ms", "ms", 50, 1],
  ["Drop rate", "drop_rate", "%", 1, 2]];

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const hms = (iso) => iso.slice(11, 19);
const seen = new Set(), feed = [], byHost = new Map();
let selected = null, last = "", thresholds = { theta_w: 0.4, theta_i: 0.7 };

function badge(text, status) {                 // status colour is never alone: dot + word
  const b = el("span", "inline-flex items-center gap-1.5");
  const dot = el("span", "inline-block w-2 h-2 rounded-full");
  dot.style.background = STATUS[status] || STATUS.neutral;
  b.append(dot, el("span", null, text));
  return b;
}

// ---- charts ---------------------------------------------------------------------------------
Chart.defaults.color = "#9c9c9c";
Chart.defaults.borderColor = "#303030";
Chart.defaults.font.family = "system-ui, -apple-system, Segoe UI, sans-serif";
Chart.defaults.animation = false;
Chart.defaults.maintainAspectRatio = false;
Chart.defaults.plugins.tooltip.mode = "index";
Chart.defaults.plugins.tooltip.intersect = false;
Chart.defaults.plugins.legend.labels.boxWidth = 10;
Chart.defaults.elements.line.borderWidth = 2;
Chart.defaults.elements.point.radius = 0;
Chart.defaults.elements.point.hoverRadius = 4;
Chart.defaults.elements.bar.borderRadius = 4;

const line = (label, color, extra = {}) => ({ label, data: [], borderColor: color, backgroundColor: color, ...extra });
const ref = (label, color) => line(label, color, { borderDash: [4, 4], borderWidth: 1, pointHitRadius: 0 });
const chart = (id, type, datasets, y = {}, legend = datasets.length > 1, x = {}) => new Chart($(id), {
  type, data: { labels: [], datasets },
  options: { scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 6 }, ...x }, y: { beginAtZero: true, ...y } },
             plugins: { legend: { display: legend, position: "bottom" } } } });
const UNIT = { min: 0, max: 1 };

const charts = {
  buf: chart("c-buf", "bar", [line("P attack", SERIES[0])], UNIT, false),
  score: chart("c-score", "line", [line("S(t)", SERIES[0]), ref("θ warning", STATUS.warning), ref("θ incident", STATUS.critical)], UNIT),
  pkt: chart("c-pkt", "line", [line("packets", SERIES[0])]),
  ports: chart("c-ports", "line", [line("source ports", SERIES[0])]),
  ratio: chart("c-ratio", "line", [line("5-tuple entropy", SERIES[0]), line("small-PSH ratio", SERIES[1])], UNIT),
  cv: chart("c-cv", "line", [line("sub-bin CV", SERIES[0])]),
  flags: chart("c-flags", "bar", FLAGS.map(([, n], i) => line(n, SERIES[i], { borderColor: "#191919", borderWidth: { top: 2 }, borderRadius: 0 })),
               { stacked: true }, true, { stacked: true }),
};

// ---- panels -----------------------------------------------------------------------------------
function renderTiles(t) {
  const box = $("tiles");
  box.replaceChildren(...TILES.map(([label, key, unit, limit, d]) => {
    let v = t[key];
    const tile = el("div", "tile");
    tile.append(el("div", "text-xs text-ink2", label));
    if (v == null) { tile.append(el("div", "text-2xl tabular-nums", "–")); return tile; }
    if (key === "drop_rate") v *= 100;
    tile.append(el("div", "text-2xl font-semibold tabular-nums", v.toFixed(d) + " "));
    tile.lastChild.append(el("span", "text-xs font-normal text-ink2", unit));
    if (limit != null) {
      const ok = v <= limit;
      const s = el("div", "text-xs mt-1");
      s.append(badge(`${ok ? "within" : "over"} target ≤ ${limit}`, ok ? "good" : "serious"));
      tile.append(s);
    }
    return tile;
  }));
}

function renderFeed() {
  $("feed-empty").hidden = feed.length > 0;
  const focused = document.activeElement?.dataset?.key;     // rows are rebuilt: keep keyboard focus
  $("feed").replaceChildren(...feed.slice().reverse().map((a) => {
    const tr = el("tr", "cursor-pointer hover:bg-white/5" + (a.dst_ip === selected ? " row-sel" : ""));
    tr.tabIndex = 0;
    tr.dataset.key = key(a);
    tr.title = `${a.event_id} · state ${a.system_state} · S ${a.aggregated_score} · P(${a.threat_class}) ${a.class_probability}`;
    tr.onclick = tr.onkeydown = (e) => { if (e.type === "click" || e.key === "Enter") select(a.dst_ip); };
    const sev = el("td", "td"); sev.append(badge(a.severity, SEV[a.severity]));
    const src = (a.top_sources || []).slice(0, 3).map((s) => `${s.src_ip}→${s.dst_port}/${s.proto} (${Math.round(s.pkt_share * 100)}%)`);
    tr.append(el("td", "td tabular-nums", hms(a.timestamp_iso)), el("td", "td tabular-nums", a.dst_ip),
      el("td", "td", (a.system_state === "LEGITIMATE" ? "cleared" : a.threat_class) + (a.degraded_window ? " · degraded" : "")), sev,
      el("td", "td text-right tabular-nums", a.p_attack.toFixed(2)), el("td", "td text-xs tabular-nums", src.join(", ") || "–"));
    return tr;
  }));
  if (focused) $("feed").querySelector(`tr[data-key="${CSS.escape(focused)}"]`)?.focus();
}

function set(c, labels, ...series) {
  c.data.labels = labels;
  series.forEach((d, i) => { c.data.datasets[i].data = d; });
  c.update();
}

function renderHost() {
  const hist = byHost.get(selected) || [];
  const a = hist[hist.length - 1];
  $("host").textContent = selected || "no host selected";
  if (!a) return;
  $("state").replaceChildren(badge(a.system_state, STATE[a.system_state]));
  $("fuzzy").textContent = a.fuzzy_suspicion.toFixed(2);
  $("ed").textContent = a.ed_resolution_used ? "used" : "not used";
  const p = a.decision_buffer_scores;
  set(charts.buf, p.map((_, i) => (i === p.length - 1 ? "now" : `t−${p.length - 1 - i}`)), p);
  // Only alert windows arrive; a null point breaks the line where windows are not consecutive.
  const rows = hist.flatMap((h, i) => (i && Date.parse(h.window_start_iso) - Date.parse(hist[i - 1].window_start_iso) > 1000 ? [null, h] : [h]));
  const t = rows.map((h) => (h ? hms(h.window_start_iso) : "gap")), ev = (k) => rows.map((h) => (h ? h.evidence[k] : null));
  set(charts.score, t, rows.map((h) => (h ? h.aggregated_score : null)), t.map(() => thresholds.theta_w), t.map(() => thresholds.theta_i));
  set(charts.pkt, t, ev("pkt_count"));
  set(charts.ports, t, ev("distinct_src_ports"));
  set(charts.ratio, t, ev("h_5tuple_norm"), ev("small_psh_ratio"));
  set(charts.cv, t, ev("subbin_cv"));
  set(charts.flags, t, ...FLAGS.map(([k]) => ev(k)));
  $("ev-table").replaceChildren(...Object.entries(a.evidence).map(([k, v]) => {
    const tr = el("tr"); tr.append(el("td", "pr-6 text-ink2", k), el("td", "text-right", String(v))); return tr;
  }));
}

function select(dst) { selected = dst; render(); }

let pending = false;          // at most one redraw per frame, however many alerts arrive
function render() {
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => { pending = false; renderFeed(); renderHost(); });
}

// Event ids restart with the server, so the key adds the window time.
const key = (a) => `${a.event_id}|${a.timestamp_iso}`;
const byTime = (a, b) => (a.timestamp_iso < b.timestamp_iso ? -1 : a.timestamp_iso > b.timestamp_iso ? 1 : 0);

function insert(arr, a, max) {   // arrays stay oldest -> newest; backfill can land after newer live alerts
  arr.push(a);
  if (arr.length > 1 && arr[arr.length - 2].timestamp_iso > a.timestamp_iso) arr.sort(byTime);
  return arr.length > max ? arr.shift() : null;
}

function add(a) {
  if (seen.has(key(a))) return;
  seen.add(key(a));
  if (a.timestamp_iso > last) last = a.timestamp_iso;
  const old = insert(feed, a, MAX_FEED);
  if (old) seen.delete(key(old));
  const h = byHost.get(a.dst_ip) || [];
  insert(h, a, MAX_HOST);
  byHost.set(a.dst_ip, h);
  if (!selected && a.system_state !== "LEGITIMATE") selected = a.dst_ip;   // follow the first incident host
  render();
}

// ---- data -------------------------------------------------------------------------------------
async function getJSON(path) { const r = await fetch(path); if (!r.ok) throw new Error(`${path}: ${r.status}`); return r.json(); }

async function backfill() {
  // since= is strict and several hosts share a window time: go back 1 s, duplicates are skipped by key
  const since = last && new Date(Date.parse(last) - 1000).toISOString().replace(/\.\d+Z$/, "Z");
  (await getJSON(`/api/v1/alerts?since=${encodeURIComponent(since)}`)).forEach(add);
  render();
}

async function health() {
  try {
    const h = await getJSON("/api/v1/health");
    thresholds = h.thresholds || thresholds;
    $("health").textContent = h.status === "error" ? `detector error: ${h.error}`
      : `${h.packets.toLocaleString()} packets · ${h.alerts} alerts buffered · last window ${h.last_window ? hms(h.last_window) : "–"} UTC`;
    $("health").style.color = h.status === "error" ? STATUS.critical : "";
  } catch (e) { $("health").textContent = "server unreachable"; }
}

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/events`);
  ws.onopen = () => { $("conn").replaceChildren(badge("live", "good")); backfill().catch(console.error); };
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.type === "alert") add(msg.data);
    else if (msg.type === "telemetry") renderTiles(msg.data);
  };
  ws.onclose = () => { $("conn").replaceChildren(badge("reconnecting…", "warning")); setTimeout(connect, 2000); };
}

renderTiles({});
health(); setInterval(health, 5000);
getJSON("/api/v1/telemetry").then(renderTiles).catch(() => {});
connect();
