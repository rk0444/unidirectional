// Live dashboard (task 5.1, redesigned for first-time readers). Backfills /api/v1/alerts, then follows
// /ws/events (Design Spec §7.3). Per-second alerts are grouped into attacks: one run per machine, from its
// first WARNING/INCIDENT window to the LEGITIMATE clear event (or GAP_S of silence).
// All page text is set with textContent: alert fields come from the network.
const MAX_FEED = 2000, GAP_S = 30;
// Midnight cyan palette: same values as the tokens in src/dashboard/input.css
const SERIES = "#22D3EE", SURFACE = "#0D162A", INK3 = "#7A8DAB", LINE = "#1E2C48";   // the one data hue is the accent
const STATUS = { good: "#2ECC71", warning: "#FDE047", serious: "#FF9333", critical: "#FF4D6D", neutral: "#9DB0CC" };

// Plain words for every code the payload carries.
const STATE = {
  LEGITIMATE: { word: "Normal", status: "good", icon: "ok", key: "nothing unusual" },
  WARNING: { word: "Watching", status: "warning", icon: "warn", key: "unusual, possibly a one-off spike" },
  INCIDENT: { word: "Under attack", status: "critical", icon: "stop", key: "sustained attack, 3 s or more" },
};
const SEV = { CRITICAL: ["Critical", "critical", 4, "▲"], HIGH: ["High", "serious", 3, "▲"], MEDIUM: ["Medium", "warning", 2, "●"],
  LOW: ["Low", "neutral", 1, "●"], INFO: ["Cleared", "good", 0, "✓"] };
const THREAT = {
  PORTSCAN: { name: "Port scan", ev: ["distinct_dst_ports", "cnt_syn", "cnt_rst"],
    what: "One machine is knocking on many doors (ports) of this host to find a service it can break into. It is often the first step of a bigger attack." },
  VOLUMETRIC_DOS: { name: "Traffic flood (DoS)", ev: ["pkt_count", "cnt_syn"],
    what: "So much traffic is aimed at this host that it, or its network link, cannot keep up. Real users get slow service or none." },
  SLOW_HTTP: { name: "Slow web attack", ev: ["distinct_src_ports", "small_psh_ratio"],
    what: "Many connections to the web server are kept open by sending each request a few bytes at a time (Slowloris). The server runs out of connection slots." },
  ROQ: { name: "Pulsing attack (RoQ)", ev: ["subbin_cv", "pkt_count"],
    what: "Short, regular bursts of traffic make this host's connections slow down again and again, while the average traffic still looks low." },
  BRUTE_FORCE: { name: "Password guessing", ev: ["distinct_src_ports", "cnt_syn"],
    what: "Repeated logins to one service, such as SSH or FTP, trying password after password." },
};
// Evidence features: [what it counts, tooltip, kind] — kind "n" count, "r" 0–1 ratio shown as %, "x" decimal.
const EVIDENCE = {
  pkt_count: ["packets in one second", "Every packet sent to this host during the second.", "n"],
  distinct_dst_ports: ["different ports contacted", "A port is a numbered door to one service, e.g. 80 for web, 22 for SSH.", "n"],
  distinct_src_ports: ["separate connections", "Counted by distinct source ports: each new connection uses a new one.", "n"],
  cnt_syn: ["connection attempts (SYN)", "A SYN packet asks to open a new TCP connection.", "n"],
  cnt_rst: ["refused or reset connections (RST)", "A RST packet aborts a connection, often because the port is closed.", "n"],
  small_psh_ratio: ["of packets are tiny data fragments", "Packets carrying only a few bytes of data, the way slow attacks dribble requests.", "r"],
  subbin_cv: ["burstiness within the second", "0 means perfectly steady traffic; higher means it arrives in bursts.", "x"],
  h_5tuple_norm: ["connection variety (0–1)", "How evenly traffic is spread over different connections.", "x"],
  iat_std_ms: ["ms variation in packet spacing", "How irregular the gaps between packets are.", "x"],
  cnt_ack: ["acknowledgements (ACK)", "ACK packets confirm received data.", "n"],
  cnt_fin: ["connection closes (FIN)", "A FIN packet closes a connection normally.", "n"],
  cnt_psh: ["data pushes (PSH)", "PSH packets carry data to be delivered at once.", "n"],
};
// Sensor tiles: [label, telemetry key, unit, target or null, digits]. Targets: Design Spec §6; drop rate: §7.3's 1% rule.
const TILES = [["CPU", "cpu_pct_of_core", "% of one core", null, 0], ["Memory", "rss_mb", "MB", 200, 0],
  ["Work per packet", "pkt_cost_us_mean", "µs", 50, 1], ["Decision per second", "window_inference_ms", "ms", 50, 1],
  ["Packets lost", "drop_rate", "%", 1, 2]];

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
// Alerts carry UTC (Design Spec §7.3); the page shows the viewer's local time and names the zone.
const hms = (iso) => new Date(iso).toLocaleTimeString("en-GB", { hour12: false });
const TZ = new Intl.DateTimeFormat("en-GB", { timeZoneName: "short" }).formatToParts(new Date()).find((p) => p.type === "timeZoneName")?.value || "local time";
const sec = (iso) => Date.parse(iso) / 1000;
const pct = (p) => `${Math.round(p * 100)}%`;
const dur = (s) => (s < 90 ? `${Math.max(1, Math.round(s))} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);
const threatName = (c) => THREAT[c]?.name || c.replaceAll("_", " ").toLowerCase();
const lc = (t) => t[0].toLowerCase() + t.slice(1);                    // "Port scan" -> "port scan", keeps "DoS"

const ICONS = {          // 16×16 outline icons, so a state is never colour alone
  ok: "M3 8.5l3 3 7-7", warn: "M8 2l6.5 11.5h-13L8 2zM8 6.5v3M8 11.6v.4", stop: "M5.5 1.5h5l4 4v5l-4 4h-5l-4-4v-5zM5.5 5.5l5 5M10.5 5.5l-5 5",
  idle: "M2 8h12",
};
function icon(name, color, size = 16) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("width", size); svg.setAttribute("height", size);
  svg.setAttribute("aria-hidden", "true");
  p.setAttribute("d", ICONS[name]); p.setAttribute("fill", "none"); p.setAttribute("stroke", color);
  p.setAttribute("stroke-width", "1.8"); p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round");
  svg.append(p);
  return svg;
}
function badge(text, status, ic) {             // dot (or icon) + word: status colour is never alone
  const b = el("span", "inline-flex items-center gap-1.5 whitespace-nowrap");
  if (ic) b.append(icon(ic, STATUS[status]));
  else { const d = el("span", "inline-block w-2 h-2 rounded-full shrink-0"); d.style.background = STATUS[status] || STATUS.neutral; b.append(d); }
  b.append(el("span", null, text));
  return b;
}
function chip(text, status, symbol) {         // tinted chip: coloured symbol + word, never colour alone
  const c = el("span", `chip chip-${status}`);
  if (symbol) { const g = el("span", null, symbol); g.setAttribute("aria-hidden", "true"); c.append(g); }
  c.append(el("span", null, text));
  return c;
}
const sevChip = (sv) => chip(SEV[sv][0], SEV[sv][1], SEV[sv][3]);
function term(text, tip) {                      // dotted underline + tooltip on hover and keyboard focus
  const t = el("span", "term", text);
  t.tabIndex = 0; t.setAttribute("data-tip", tip); t.setAttribute("aria-label", `${text}: ${tip}`);
  return t;
}

// ---- state
const seen = new Set(), feed = [];
let selected = null, pinned = false, thresholds = { theta_w: 0.4, theta_i: 0.7 }, normal = {}, protectedNets = [], now = "";
// True once this server run has reported a window of its own. Until then `now` may be a stored alert's
// time (alert history after a restart), so "N s ago" would be wrong; the end time is shown instead.
let clockSeen = false;
const ended = (a) => { const t = a.cleared || a.last.window_start_iso;
  return clockSeen ? `${dur(Math.max(0, sec(now) - sec(t)))} ago` : `at ${hms(t)}`; };
let telemetry = {}, packets = 0, rate = null, prevHealth = null, online = null, watched = 0, detError = "";   // online: null before first contact

// ---- charts -----------------------------------------------------------------------------------
Chart.defaults.color = INK3;
Chart.defaults.borderColor = LINE;
Chart.defaults.font.family = "'IBM Plex Sans', system-ui, 'Segoe UI', sans-serif";
Chart.defaults.animation = false;
Chart.defaults.maintainAspectRatio = false;
Chart.defaults.plugins.tooltip.mode = "index";
Chart.defaults.plugins.tooltip.intersect = false;
Chart.defaults.plugins.legend.display = false;
Chart.defaults.elements.line.borderWidth = 2;
Chart.defaults.elements.point.radius = 0;
Chart.defaults.elements.point.hoverRadius = 4;
// Shaded horizontal zones behind the data: options.plugins.zones = [{from, to, color, label}]
Chart.register({ id: "zones", beforeDatasetsDraw(c, _, zones) {
  if (!zones?.length) return;
  const { ctx, chartArea: a, scales: { y } } = c;
  ctx.save();
  for (const z of zones) {
    const top = y.getPixelForValue(Math.min(z.to, y.max)), bot = y.getPixelForValue(Math.max(z.from, y.min));
    if (bot <= top) continue;
    ctx.fillStyle = z.color + "26";              // ~15% alpha
    ctx.fillRect(a.left, top, a.right - a.left, bot - top);
    if (z.label) { ctx.fillStyle = z.color; ctx.font = "600 11px 'IBM Plex Sans', system-ui, sans-serif"; ctx.textAlign = "right"; ctx.fillText(z.label, a.right - 4, top + 13); }
  }
  ctx.restore();
} });

// The zone names are the y-axis labels, at each zone's middle, so they never sit on the line.
const zoneTicks = () => [
  { value: thresholds.theta_w / 2, label: "Normal", color: STATUS.good },
  { value: (thresholds.theta_w + thresholds.theta_i) / 2, label: "Warning", color: STATUS.warning },
  { value: (thresholds.theta_i + 1) / 2, label: "Attack", color: STATUS.critical }];
const level = new Chart($("c-level"), {
  type: "line",
  data: { labels: [], datasets: [{ label: "Threat level", data: [], borderColor: SERIES, backgroundColor: SERIES, spanGaps: false }] },
  options: { scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 6 } },
      y: { min: 0, max: 1, grid: { display: false }, afterBuildTicks: (ax) => { ax.ticks = zoneTicks(); },
        ticks: { autoSkip: false, callback: (v) => zoneTicks().find((t) => t.value === v)?.label } } },
    plugins: { tooltip: { callbacks: { label: (i) => `Threat level ${i.parsed.y.toFixed(2)}` } } } },
});
const sparks = new Map();                       // evidence key -> Chart

// ---- attacks ------------------------------------------------------------------------------------

function setZones() {
  level.options.plugins.zones = [
    { from: 0, to: thresholds.theta_w, color: STATUS.good },
    { from: thresholds.theta_w, to: thresholds.theta_i, color: STATUS.warning },
    { from: thresholds.theta_i, to: 1, color: STATUS.critical }];
}
setZones();

function buildAttacks() {                       // feed is oldest -> newest
  const open = new Map(), out = [];
  for (const a of feed) {
    let atk = open.get(a.dst_ip);
    if (a.system_state === "LEGITIMATE") {
      if (atk) { atk.cleared = a.window_start_iso; open.delete(a.dst_ip); }
      continue;
    }
    if (atk && sec(a.window_start_iso) - sec(atk.last.window_start_iso) > GAP_S) { open.delete(a.dst_ip); atk = null; }
    if (!atk) { atk = { host: a.dst_ip, id: `${a.dst_ip}|${a.window_start_iso}`, events: [], classes: {}, sources: new Map(), suspects: new Map(), peak: "MEDIUM" }; open.set(a.dst_ip, atk); out.push(atk); }
    atk.events.push(a); atk.last = a;
    const w = a.system_state === "INCIDENT" ? 2 : 1;          // incident windows count double for the label
    atk.classes[a.threat_class] = (atk.classes[a.threat_class] || 0) + w;
    if (SEV[a.severity][2] > SEV[atk.peak][2]) atk.peak = a.severity;
    for (const s of a.top_sources || []) atk.sources.set(s.src_ip, (atk.sources.get(s.src_ip) || 0) + s.pkt_share);
    (a.suspects || []).forEach((s, i) => {      // per second, sources ranked by the class's own signature
      const v = atk.suspects.get(s.src_ip) || { ip: s.src_ip, first: 0, seconds: 0, ports: 0, conns: 0, packets: 0 };
      v.first += i === 0; v.seconds += 1; v.packets += s.packets;
      v.ports = Math.max(v.ports, s.dst_ports); v.conns = Math.max(v.conns, s.connections);
      atk.suspects.set(s.src_ip, v);
    });
  }
  for (const atk of out) {
    atk.cls = Object.entries(atk.classes).sort((x, y) => y[1] - x[1])[0][0];
    atk.start = atk.events[0].window_start_iso;
    atk.ongoing = !atk.cleared && (!now || sec(now) - sec(atk.last.window_start_iso) <= GAP_S);
    atk.secs = sec(atk.cleared || atk.last.window_start_iso) - sec(atk.start) + (atk.cleared ? 0 : 1);
    atk.state = atk.ongoing ? atk.last.system_state : "LEGITIMATE";
    const tot = [...atk.sources.values()].reduce((x, y) => x + y, 0) || 1;
    atk.top = [...atk.sources.entries()].sort((x, y) => y[1] - x[1]).map(([ip, v]) => [ip, v / tot]);
    // Likely source: ranked first in the most seconds (older alerts without suspects: none).
    atk.suspect = [...atk.suspects.values()].sort((x, y) => y.first - x.first || y.packets - x.packets)[0] || null;
  }
  return out;
}

// ---- panels -------------------------------------------------------------------------------------
function renderKpis(attacks) {
  if (detError) {
    $("kpi-card").dataset.state = "serious";
    $("kpi-status-icon").replaceChildren(icon("warn", STATUS.serious, 22));
    $("kpi-status").textContent = "Detector stopped"; $("kpi-status-sub").textContent = detError;
    announce(`Detector stopped: ${detError}`);
    return;
  }
  if (!online) {                                  // never claim "All clear" without a sensor to vouch for it
    $("kpi-card").dataset.state = "unknown";
    $("kpi-status-icon").replaceChildren(icon("idle", STATUS.neutral, 22));
    $("kpi-status").textContent = online === null ? "Connecting…" : "No connection";
    $("kpi-status-sub").textContent = online === null ? "Waiting for the sensor to answer" : "Status unknown until the sensor answers again";
    announce($("kpi-status").textContent);
    for (const k of ["active", "hit", "rate"]) { $(`kpi-${k}`).textContent = "–"; $(`kpi-${k}-sub`).textContent = ""; }
    return;
  }
  const live = attacks.filter((a) => a.ongoing);
  const worst = live.find((a) => a.state === "INCIDENT") || live.find((a) => a.state === "WARNING");
  const st = worst ? worst.state : "LEGITIMATE", s = STATE[st];
  $("kpi-card").dataset.state = s.status;
  $("kpi-status-icon").replaceChildren(icon(s.icon, STATUS[s.status], 22));
  const hit = new Set(live.map((a) => a.host));
  if (worst) {
    $("kpi-status").textContent = st === "INCIDENT" ? "Under attack" : "Watching";
    $("kpi-status-sub").textContent = (st === "INCIDENT" ? `${threatName(worst.cls)} on ${worst.host} · ${dur(worst.secs)}`
      : `Unusual traffic to ${worst.host}, looks like a ${lc(threatName(worst.cls))}`)
      + (worst.suspect ? ` · likely from ${worst.suspect.ip}` : "") + (hit.size > 1 ? ` · +${hit.size - 1} more machine${hit.size > 2 ? "s" : ""}` : "");
  } else {
    $("kpi-status").textContent = "All clear";
    const lastEnd = attacks.length ? attacks[attacks.length - 1] : null;
    $("kpi-status-sub").textContent = lastEnd && now
      ? `Last attack (${lc(threatName(lastEnd.cls))} on ${lastEnd.host}) ended ${ended(lastEnd)}`
      : "Nothing suspicious seen yet";
  }
  announce(worst ? `${$("kpi-status").textContent}: ${lc(threatName(worst.cls))} on ${worst.host}` : "All clear");
  $("kpi-active").textContent = live.length;
  $("kpi-active-sub").textContent = `${attacks.length} so far`;
  $("kpi-hit").textContent = hit.size;
  $("kpi-hit-sub").textContent = watched ? `of ${watched.toLocaleString(undefined, watched > 1e6 ? { notation: "compact" } : {})} watched` : "";
  $("kpi-rate").textContent = rate == null ? "–" : Math.round(rate).toLocaleString();
  $("kpi-rate-sub").textContent = `${packets.toLocaleString()} inspected` + (rate == null ? " · measuring…" : "");
  $("topbar-net").textContent = protectedNets.join(", ");
}

function announce(t) { if ($("kpi-live").textContent !== t) $("kpi-live").textContent = t; }   // screen readers hear changes only

function renderHosts(attacks) {
  const last = new Map();
  for (const a of attacks) last.set(a.host, a);
  const cards = [...last.values()].sort((x, y) => (x.host < y.host ? -1 : 1)).map((a) => {
    const s = STATE[a.state];
    const b = el("button", "host" + (selected && selected.startsWith(a.host + "|") ? " host-sel" : ""));
    b.type = "button"; b.dataset.status = s.status; b.dataset.focus = `host|${a.host}`;
    b.setAttribute("aria-label", `${a.host}: ${s.word}. Show its latest attack.`);
    const top = el("div", "flex items-center justify-between gap-2");
    top.append(el("span", "font-semibold font-mono", a.host), chip(s.word, s.status, SEV[a.ongoing ? a.peak : "INFO"][3]));
    b.append(top, el("div", "text-xs text-ink3 mt-1", a.ongoing
      ? `${threatName(a.cls)} · ${dur(a.secs)} so far`
      : `Last: ${lc(threatName(a.cls))}, ended ${ended(a)}`));
    b.onclick = () => select(a.id, true);
    return b;
  });
  if (!cards.length) {
    const c = el("div", "host"); c.dataset.status = "good";
    const top = el("div", "flex items-center justify-between gap-2");
    top.append(el("span", "font-semibold font-mono", protectedNets.join(", ") || "Protected network"), chip("Normal", "good", "✓"));
    c.append(top, el("div", "text-xs text-ink3 mt-1", "No machine here has raised an alert."));
    cards.push(c);
  }
  $("hosts").replaceChildren(...cards);
}

function renderAttacks(attacks) {
  $("attacks-empty").hidden = attacks.length > 0;
  $("attacks").replaceChildren(...attacks.slice().reverse().map((a) => {
    const tr = el("tr", "row" + (a.id === selected ? " row-sel" : ""));
    tr.tabIndex = 0; tr.dataset.id = a.id; tr.dataset.focus = a.id; tr.setAttribute("aria-selected", a.id === selected);
    tr.onclick = tr.onkeydown = (e) => { if (e.type === "click" || e.key === "Enter" || e.key === " ") { e.preventDefault?.(); select(a.id, true); } };
    const name = el("td", "td"); name.append(el("div", "font-semibold" + (a.ongoing ? "" : " text-ink2"), threatName(a.cls)), el("div", "text-[11px] text-ink3 font-mono", a.cls));
    // Ongoing: worst level so far. Ended: "Ended" with the worst level it reached.
    const sev = el("td", "td"); sev.append(a.ongoing ? sevChip(a.peak) : chip("Ended", "neutral", "■"));
    if (!a.ongoing) sev.append(el("div", "text-[11px] text-ink3 mt-0.5", `worst: ${SEV[a.peak][0]}`));
    const src = a.suspect ? a.suspect.ip : a.top[0] ? `${a.top[0][0]} (busiest)` : "–";
    const mono = "td font-mono text-xs tabular-nums" + (a.ongoing ? "" : " text-ink2");
    tr.append(name, el("td", mono + " hidden sm:table-cell", a.host), el("td", mono + " hidden md:table-cell", src),
      el("td", mono, hms(a.start)), el("td", mono, dur(a.secs)), sev);
    return tr;
  }));
}

function fmt(v, kind) { return kind === "r" ? pct(v) : kind === "x" ? v.toFixed(2) : Math.round(v).toLocaleString(); }
function normalText(k, kind) {
  const r = normal[k];
  if (!r) return "";
  const [lo, hi] = r;
  return lo <= (kind === "n" ? 1 : 0) ? `normal: up to ${fmt(hi, kind)}` : `normal: ${fmt(lo, kind)}–${fmt(hi, kind)}`;
}

const SIGN = { dst_ports: (v) => `up to ${v.ports.toLocaleString()} different ports in one second`,
  connections: (v) => `up to ${v.conns.toLocaleString()} connections in one second`,
  packets: (v) => `${v.packets.toLocaleString()} packets in all` };
function sourceText(atk) {
  const v = atk.suspect, n = atk.events.length;
  if (!v) return atk.top.length ? [el("span", null, `Busiest senders: ${atk.top.slice(0, 3).map(([ip, s]) => `${ip} (${pct(s)})`).join(", ")}.`)] : [];
  const by = atk.events.find((e) => e.threat_class === atk.cls && e.suspects?.length)?.suspects[0].ranked_by || "packets";
  const others = [...atk.suspects.values()].filter((x) => x !== v && x.first > 0).map((x) => x.ip);
  return [el("span", null, "Likely source: "), el("strong", "tabular-nums", v.ip),
    el("span", null, ` — the top sender of this attack's signature in ${v.first} of ${n} seconds, ${SIGN[by](v)}.`
      + (others.length ? ` Also ranked first at times: ${others.slice(0, 3).join(", ")}.` : ""))];
}

function renderEvidence(atk) {
  const keys = THREAT[atk.cls]?.ev || ["pkt_count"];
  const labels = atk.events.map((e) => hms(e.window_start_iso));
  $("evidence").replaceChildren(...keys.map((k) => {
    const [what, tip, kind] = EVIDENCE[k], r = normal[k];
    const v = atk.ongoing ? atk.last.evidence[k] : Math.max(...atk.events.map((e) => e.evidence[k]));
    const high = r && v > r[1];
    const box = el("div", "ev");
    const line = el("p", "text-sm");
    const t = term(what, tip); t.dataset.focus = `term|${k}`;
    line.append(el("span", "text-xl font-semibold font-mono tabular-nums mr-1.5", fmt(v, kind)), t);
    const bars = el("div", "grid grid-cols-[3.5rem_minmax(0,1fr)] items-center gap-x-2 gap-y-1 mt-1.5 text-[11px] text-ink3");
    if (r) {                                      // both bars on one scale: this value against the normal top
      const top = Math.max(v, r[1]) || 1, bar = (w, c) => { const b = el("div", "bar"), f = el("span"); f.style.width = `${Math.max(2, Math.round(100 * w / top))}%`; f.style.background = c; b.append(f); return b; };
      bars.append(el("span", null, "this"), bar(v, high ? STATUS[SEV[atk.peak][1]] : SERIES), el("span", null, "normal"), bar(r[1], INK3));
    }
    const meta = el("p", "text-xs text-ink3 mt-1");
    meta.append(el("span", null, [atk.ongoing ? "this second" : "highest in any one second", r && normalText(k, kind)].filter(Boolean).join(" · ") + " "));
    if (high) meta.append(chip("above normal", "serious", "▲"));
    const wrap = el("div", "relative h-12 mt-1"), cv = el("canvas");
    cv.setAttribute("role", "img"); cv.setAttribute("aria-label", `${what} per second during this attack`);
    wrap.append(cv); box.append(line, bars, meta, wrap);
    sparks.get(k)?.destroy();
    sparks.set(k, new Chart(cv, {
      type: "line",
      data: { labels, datasets: [{ label: what, data: atk.events.map((e) => e.evidence[k]), borderColor: SERIES, backgroundColor: SERIES }] },
      options: { scales: { x: { display: false }, y: { display: false, beginAtZero: true,
          suggestedMax: r ? r[1] * 1.2 : undefined } },
        plugins: { zones: r ? [{ from: r[0], to: r[1], color: STATUS.neutral }] : [],
          tooltip: { callbacks: { label: (i) => `${fmt(i.parsed.y, kind)} ${what}` } } } },
    }));
    return box;
  }));
}

function renderDetail(attacks) {
  const atk = attacks.find((a) => a.id === selected);
  $("detail").hidden = !atk;
  $("detail-chip").replaceChildren(...(atk ? [atk.ongoing ? sevChip(atk.peak) : chip("Ended", "neutral", "■")] : []));
  $("level-empty").classList.toggle("hidden", !!atk);     // a class: the note's "flex" would beat the hidden attribute
  if (!atk) {
    level.data.labels = []; level.data.datasets[0].data = []; level.update();
    $("detail-h").textContent = attacks.length ? "Select an attack to see the details" : "Details appear here"; $("detail-sub").textContent = ""; return; }
  const a = atk.ongoing ? atk.last : atk.events.reduce((x, y) => (y.aggregated_score > x.aggregated_score ? y : x));
  $("detail-h").textContent = `${threatName(atk.cls)} on ${atk.host}`;
  $("detail-sub").textContent = `${atk.ongoing ? "Ongoing" : "Ended"} · started ${hms(atk.start)} ${TZ} · ${atk.ongoing ? "so far " : "lasted "}${dur(atk.secs)} · worst level ${SEV[atk.peak][0]}`;
  const also = Object.keys(atk.classes).filter((c) => c !== atk.cls).map((c) => lc(threatName(c)));
  $("explain").textContent = (THREAT[atk.cls]?.what || "") + (also.length ? ` Some seconds also looked like: ${also.join(", ")}.` : "");
  $("sources").replaceChildren(...sourceText(atk));

  // Threat level: S(t) per second; a gap breaks the line where seconds are not consecutive.
  const rows = atk.events.flatMap((e, i) => (i && sec(e.window_start_iso) - sec(atk.events[i - 1].window_start_iso) > 1 ? [null, e] : [e]));
  level.data.labels = rows.map((e) => (e ? hms(e.window_start_iso) : ""));
  level.data.datasets[0].data = rows.map((e) => (e ? e.aggregated_score : null));
  level.update();

  $("last5-h").textContent = atk.ongoing ? "Last 5 seconds" : `The 5 seconds up to its peak (${hms(a.window_start_iso)})`;
  const p = a.decision_buffer_scores;
  $("last5").replaceChildren(...p.map((v, i) => {
    const li = el("li", "cell");
    li.style.background = `color-mix(in srgb, ${SERIES} ${Math.round(10 + v * 45)}%, ${SURFACE})`;
    li.append(el("span", "text-base font-semibold font-mono tabular-nums", pct(v)), el("span", "text-[11px] text-ink2", i === p.length - 1 ? "now" : `${p.length - 1 - i} s ago`));
    return li;
  }));

  renderEvidence(atk);
  $("confidence").replaceChildren(el("span", null, atk.ongoing ? "In the latest second the model was " : `At its peak (${hms(a.window_start_iso)}) the model was `), el("strong", null, pct(a.p_attack)),
    el("span", null, ` sure the traffic was an attack, and ${pct(a.class_probability)} sure it was a ${lc(threatName(a.threat_class))}.`));
  $("ev-table").replaceChildren(...Object.entries(a.evidence).map(([k, v]) => {
    const tr = el("tr"); tr.append(el("td", "pr-6 py-0.5 text-ink2", EVIDENCE[k]?.[0] || k), el("td", "pr-4 text-right", String(v)),
      el("td", "text-xs text-ink2", normalText(k, EVIDENCE[k]?.[2] || "x"))); return tr;
  }));
  $("seconds").replaceChildren(...atk.events.slice().reverse().map((e) => {
    const tr = el("tr"), lv = el("td", "td"); lv.append(sevChip(e.severity));
    tr.append(el("td", "td", hms(e.window_start_iso)), el("td", "td", STATE[e.system_state].word), lv,
      el("td", "td text-right", pct(e.p_attack)), el("td", "td text-right", e.aggregated_score.toFixed(2)));
    return tr;
  }));
  const dd = (t, v, tip) => { const d = el("div"); d.append(el("dt", "text-ink2 text-xs", t), el("dd", "tabular-nums", v), el("dd", "text-xs text-ink2", tip)); return d; };
  $("internals").replaceChildren(
    dd("Fuzzy suspicion", a.fuzzy_suspicion.toFixed(2), "A rule-based second opinion from traffic volume and variety (0 calm, 1 suspicious). Shown for explanation; it does not raise alerts on its own."),
    dd("Prototype check", a.ed_resolution_used ? "used" : "not used", "When the forest model is unsure, the window is compared with typical examples of each class (Euclidean distance)."),
    dd("Score and thresholds", `${a.aggregated_score.toFixed(2)} (warning > ${thresholds.theta_w}, attack > ${thresholds.theta_i})`,
      "Weighted mean of the last 5 attack chances, newest weighted most. Attack also needs 3 of the last 5 seconds above 50%."),
    dd("Event id", a.event_id, a.degraded_window ? "Over 1% of packets were lost in this second, so the evidence may be incomplete." : ""));
}

function renderSensor() {
  const d = telemetry.drop_rate;
  $("kpi-lost").textContent = d == null ? "–" : `${(d * 100).toFixed(d ? 2 : 0)}%`;
  $("kpi-lost-sub").textContent = d == null ? "" : "last second";
  const t = telemetry, over = TILES.filter(([, k, , lim]) => lim != null && t[k] != null && (k === "drop_rate" ? t[k] * 100 : t[k]) > lim);
  const sum = $("sensor-sum");
  if (t.cpu_pct_of_core == null) sum.replaceChildren(badge("Sensor: waiting for the first second of traffic", "neutral"));
  else {
    sum.replaceChildren(over.length ? badge(`Sensor over target: ${over.map(([l]) => l.toLowerCase()).join(", ")}`, "serious", "warn") : badge("Sensor healthy", "good", "ok"),
      el("span", "text-ink2 tabular-nums ml-2", `${t.pkt_cost_us_mean.toFixed(1)} µs per packet · ${(t.drop_rate * 100).toFixed(2)}% packets lost · ${Math.round(t.rss_mb)} MB · CPU ${Math.round(t.cpu_pct_of_core)}%`));
  }
  $("tiles").replaceChildren(...TILES.map(([label, key, unit, limit, d]) => {
    let v = t[key];
    const tile = el("div", "tile");
    tile.append(el("div", "text-xs text-ink2", label));
    if (v == null) { tile.append(el("div", "text-2xl tabular-nums", "–")); return tile; }
    if (key === "drop_rate") v *= 100;
    const val = el("div", "text-2xl font-semibold tabular-nums", v.toFixed(d) + " ");
    val.append(el("span", "text-xs font-normal text-ink2", unit));
    tile.append(val);
    if (limit != null) { const ok = v <= limit, s = el("div", "text-xs mt-1"); s.append(badge(`${ok ? "within" : "over"} target ≤ ${limit}`, ok ? "good" : "serious")); tile.append(s); }
    return tile;
  }));
}

function renderKey() {
  for (const [id, st] of [["key-normal", "LEGITIMATE"], ["key-watching", "WARNING"], ["key-attack", "INCIDENT"]]) {
    const s = STATE[st], b = badge(`${s.word}: ${s.key}`, s.status, s.icon);
    $(id).replaceChildren(b);
  }
}

function select(id, byUser) { selected = id; if (byUser) pinned = true; render(); }

let pending = false;          // at most one redraw per frame, however many alerts arrive
function render() {
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => {
    pending = false;
    const attacks = buildAttacks();
    if (selected && !attacks.some((a) => a.id === selected)) selected = null;      // aged out of the feed
    if (!pinned || !selected) selected = (attacks.filter((a) => a.ongoing).pop() || attacks[attacks.length - 1])?.id || null;
    const focused = document.activeElement?.dataset?.focus;   // panels are rebuilt: put keyboard focus back
    renderKpis(attacks); renderHosts(attacks); renderAttacks(attacks); renderDetail(attacks);
    if (focused && document.activeElement?.dataset?.focus !== focused) document.querySelector(`[data-focus="${CSS.escape(focused)}"]`)?.focus();
  });
}
// Event ids restart with the server, so the key adds the window time.
const key = (a) => `${a.event_id}|${a.timestamp_iso}`;
const byTime = (a, b) => (a.timestamp_iso < b.timestamp_iso ? -1 : a.timestamp_iso > b.timestamp_iso ? 1 : 0);

function add(a) {
  if (seen.has(key(a))) return;
  seen.add(key(a));
  if (a.window_start_iso > now) now = a.window_start_iso;
  feed.push(a);
  if (feed.length > 1 && feed[feed.length - 2].timestamp_iso > a.timestamp_iso) feed.sort(byTime);   // backfill after live
  if (feed.length > MAX_FEED) seen.delete(key(feed.shift()));
  render();
}

// ---- data ---------------------------------------------------------------------------------------
async function getJSON(path) { const r = await fetch(path); if (!r.ok) throw new Error(`${path}: ${r.status}`); return r.json(); }

let last = "";
async function backfill() {
  // since= is strict and several hosts share a window time: go back 1 s, duplicates are skipped by key
  last = feed.length ? feed[feed.length - 1].timestamp_iso : "";
  const since = last && new Date(Date.parse(last) - 1000).toISOString().replace(/\.\d+Z$/, "Z");
  (await getJSON(`/api/v1/alerts?since=${encodeURIComponent(since)}`)).forEach(add);
  render();
}

async function health() {
  try {
    const h = await getJSON("/api/v1/health");
    online = true;
    if (h.thresholds) { thresholds = h.thresholds; setZones(); }
    protectedNets = h.protected || protectedNets; watched = h.hosts_watched ?? watched;
    // Packets/s from two polls of one server run; "–" after a restart or reconnect, never a negative rate.
    rate = prevHealth && h.uptime_s > prevHealth.uptime_s && h.packets >= prevHealth.packets
      ? (h.packets - prevHealth.packets) / (h.uptime_s - prevHealth.uptime_s) : null;
    prevHealth = h; packets = h.packets;
    if (h.last_window) clockSeen = true;
    if (h.last_window && h.last_window > now) now = h.last_window;
    detError = h.status === "error" ? h.error || "unknown error" : "";
    render();
  } catch (e) { prevHealth = rate = null; online = false; render(); $("conn").replaceChildren(chip("server unreachable", "critical", "■")); }
}

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/events`);
  ws.onopen = () => { online = true; render(); $("conn").replaceChildren(chip("Live", "good", "●")); backfill().catch(console.error); };
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.type === "alert") add(msg.data);
    else if (msg.type === "telemetry") {
      telemetry = msg.data; renderSensor();
      if (msg.data.window_start_iso) clockSeen = true;
      if (msg.data.window_start_iso > now) { now = msg.data.window_start_iso; render(); }
    }
  };
  ws.onclose = () => { prevHealth = rate = null; online = false; render(); $("conn").replaceChildren(chip("Reconnecting…", "warning", "●")); setTimeout(connect, 2000); };
}

for (const a of document.querySelectorAll(".rail a"))
  a.addEventListener("click", () => document.querySelectorAll(".rail a").forEach((x) => x.setAttribute("aria-current", x === a)));
// 6: Chart.js reads its font when it draws: redraw once the web fonts have arrived
document.fonts?.ready.then(() => { level.update(); sparks.forEach((c) => c.update()); });

$("tz-note").textContent = `newest first · times in ${TZ} · select a row for details`;
renderKey(); renderSensor(); render();
getJSON("normal.json").then((n) => { normal = n.ranges; render(); }).catch(() => {});
getJSON("/api/v1/telemetry").then((t) => { telemetry = t; renderSensor(); }).catch(() => {});
health(); setInterval(health, 5000);
connect();
