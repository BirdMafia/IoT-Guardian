"use strict";

// ---------- helpers ----------
const $ = (sel, root = document) => root.querySelector(sel);
const view = () => $("#view");
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));
const KIND_LABEL = { leak: "Water leak", climate: "Temperature & humidity", door: "Door / window",
  motion: "Motion", multi: "Multi-sensor" };
const KIND_ICON = { leak: "💧", climate: "🌡️", door: "🚪", motion: "👣", multi: "◎" };
const RULE_LABEL = { leak: "Water detected", temp_low: "Too cold", temp_high: "Too hot",
  humidity_high: "Humidity high", battery_low: "Battery low", door_open_long: "Door left open",
  door_away: "Door opened while away", motion_away: "Motion while away", offline: "Sensor offline" };

let state = { me: null, overview: null, serverOffset: 0 };

async function api(path, options = {}) {
  const init = { credentials: "same-origin", headers: {}, ...options };
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
    init.headers["Content-Type"] = "application/json";
  }
  if (init.method && init.method !== "GET") init.headers["X-Guardian"] = "1";
  const response = await fetch(path, init);
  let data = {};
  try { data = await response.json(); } catch (_) { /* empty body */ }
  if (response.status === 401 && path !== "/api/login") { showLogin(); throw new Error("signed out"); }
  if (!response.ok) throw new Error(data.detail || data.error || `HTTP ${response.status}`);
  return data;
}

function now() { return Math.floor(Date.now() / 1000) + state.serverOffset; }

function ago(at) {
  if (!at) return "never";
  const s = Math.max(0, now() - at);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

function clock(at) {
  return new Date(at * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });
}

function toast(message, bad = false) {
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " bad" : "");
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

function setTab(name) {
  document.querySelectorAll(".tabs a").forEach((a) => a.classList.toggle("on", a.dataset.tab === name));
}

// ---------- sign in ----------
function showLogin() {
  $("#tabs").hidden = true;
  view().innerHTML = `
    <section class="card narrow">
      <h1>Sign in</h1>
      <p class="muted">Your hub keeps everything at home. Sign in with the user you created with
      <code>iot-guardian user &lt;name&gt;</code>.</p>
      <form id="login" class="form">
        <label>User name<input name="user" autocomplete="username" required></label>
        <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
        <button class="primary">Sign in</button>
        <p id="login-error" class="error" hidden></p>
      </form>
    </section>`;
  $("#login").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      await api("/api/login", { method: "POST", body: { user: form.get("user"), password: form.get("password") } });
      start();
    } catch (error) {
      const el = $("#login-error"); el.hidden = false; el.textContent = error.message;
    }
  });
}

// ---------- values ----------
function reading(device, kind) {
  const r = device.latest[kind];
  return r ? r.value : undefined;
}

function valueChips(device) {
  const chips = [];
  const t = reading(device, "temperature_c"), h = reading(device, "humidity_pct");
  const leak = reading(device, "leak"), door = reading(device, "contact_open"), motion = reading(device, "motion");
  if (t !== undefined) chips.push(`<span class="big">${t.toFixed(1)}°C</span>`);
  if (h !== undefined) chips.push(`<span class="mid">${Math.round(h)}%</span>`);
  if (leak !== undefined) chips.push(leak ? `<span class="pill critical">WATER</span>` : `<span class="pill ok">Dry</span>`);
  if (door !== undefined) chips.push(door ? `<span class="pill warning">Open</span>` : `<span class="pill ok">Closed</span>`);
  if (motion !== undefined) chips.push(motion ? `<span class="pill warning">Motion</span>` : `<span class="pill ok">Still</span>`);
  if (!chips.length) chips.push(`<span class="muted">No readings yet</span>`);
  return chips.join(" ");
}

function battery(device) {
  const b = reading(device, "battery_v");
  if (b === undefined) return "";
  const pct = Math.max(0, Math.min(100, Math.round((b - 3.2) / (4.1 - 3.2) * 100)));
  return `<span class="battery ${pct < 15 ? "low" : ""}" title="${b.toFixed(2)} V">🔋 ${pct}%</span>`;
}

const STATUS_TEXT = { online: "Online", offline: "Offline", waiting: "Waiting to pair", removed: "Removed" };

function deviceCard(device) {
  const stale = device.status === "offline";
  return `
    <a class="card device ${stale ? "stale" : ""}" href="#device/${encodeURIComponent(device.id)}">
      <div class="row between">
        <div><span class="icon">${KIND_ICON[device.kind] || "◎"}</span> <strong>${esc(device.name)}</strong></div>
        <span class="status ${device.status}">${STATUS_TEXT[device.status]}</span>
      </div>
      <div class="values">${valueChips(device)}</div>
      <div class="row between small muted">
        <span>${stale ? "Last heard " : "Updated "}${ago(device.last_seen)}${stale ? " · values may be out of date" : ""}</span>
        ${battery(device)}
      </div>
    </a>`;
}

function alertItem(alert, withAck = true) {
  const resolved = alert.resolved_at;
  return `
    <li class="alert ${alert.severity} ${resolved ? "resolved" : ""}">
      <div class="row between">
        <strong>${esc(RULE_LABEL[alert.rule] || alert.rule)}</strong>
        <span class="small muted">${ago(alert.opened_at)}</span>
      </div>
      <p>${esc(alert.message)}</p>
      <div class="row between small">
        <span class="muted">${resolved ? "Resolved " + ago(alert.resolved_at)
          : alert.acked_at ? "Seen by " + esc(alert.acked_by) : alert.severity.toUpperCase()}</span>
        ${withAck && !resolved && !alert.acked_at ? `<button class="ghost" data-ack="${alert.id}">Mark as seen</button>` : ""}
      </div>
    </li>`;
}

function bindAcks(root) {
  root.querySelectorAll("[data-ack]").forEach((button) => button.addEventListener("click", async () => {
    button.disabled = true;
    try { await api(`/api/alerts/${button.dataset.ack}/ack`, { method: "POST", body: {} }); refresh(); }
    catch (error) { toast(error.message, true); button.disabled = false; }
  }));
}

// ---------- views ----------
async function loadOverview() {
  const data = await api("/api/overview");
  state.serverOffset = data.now - Math.floor(Date.now() / 1000);
  state.overview = data;
  const count = data.alerts.filter((a) => !a.acked_at).length;
  const badge = $("#alert-count");
  badge.hidden = !count; badge.textContent = count;
  return data;
}

async function homeView() {
  setTab("home");
  const data = await loadOverview();
  const critical = data.alerts.filter((a) => a.severity === "critical");
  const offline = data.devices.filter((d) => d.status === "offline");
  let banner;
  if (critical.length) banner = `<div class="banner critical"><strong>${critical.length} urgent alert${critical.length > 1 ? "s" : ""}</strong><span>${esc(critical[0].message)}</span></div>`;
  else if (data.alerts.length) banner = `<div class="banner warning"><strong>${data.alerts.length} thing${data.alerts.length > 1 ? "s" : ""} need a look</strong><span>${esc(data.alerts[0].message)}</span></div>`;
  else banner = `<div class="banner ok"><strong>All clear</strong><span>${data.devices.length} sensor${data.devices.length === 1 ? "" : "s"} reporting normally.</span></div>`;

  const rooms = {};
  data.devices.forEach((d) => (rooms[d.room || "Other"] = rooms[d.room || "Other"] || []).push(d));
  const refused = Object.entries(data.rejected || {});
  view().innerHTML = `
    ${banner}
    <section class="card row between away">
      <div><strong>Away mode</strong><div class="small muted">Urgent alert if a door opens or motion is seen.</div></div>
      <label class="switch"><input type="checkbox" id="away" ${data.settings.away_mode ? "checked" : ""}><span></span></label>
    </section>
    ${data.alerts.length ? `<h2>Needs attention</h2><ul class="alerts">${data.alerts.slice(0, 4).map((a) => alertItem(a)).join("")}</ul>` : ""}
    ${data.devices.length ? Object.entries(rooms).map(([room, list]) => `
      <h2>${esc(room)}</h2><div class="grid">${list.map(deviceCard).join("")}</div>`).join("")
      : `<section class="card"><h2>No sensors yet</h2><p>Add your first sensor from the <a href="#sensors">Sensors</a> tab.</p></section>`}
    <h2>Security</h2>
    <section class="card small">
      ${refused.length ? `<p>Refused sensor messages since the hub started:</p><ul class="plain">${refused.map(([reason, n]) =>
        `<li><strong>${n}</strong> × ${esc(reason)}</li>`).join("")}</ul>`
        : `<p class="muted">No forged, replayed or tampered sensor messages since the hub started.</p>`}
      ${offline.length ? `<p class="warning-text">${offline.length} sensor${offline.length > 1 ? "s are" : " is"} offline, so ${offline.length > 1 ? "their" : "its"} readings are stale.</p>` : ""}
    </section>`;
  bindAcks(view());
  $("#away").addEventListener("change", async (event) => {
    try { await api("/api/settings", { method: "PATCH", body: { away_mode: event.target.checked } });
      toast(event.target.checked ? "Away mode on" : "Away mode off"); }
    catch (error) { toast(error.message, true); event.target.checked = !event.target.checked; }
  });
}

async function alertsView() {
  setTab("alerts");
  await loadOverview();
  const { alerts } = await api("/api/alerts?all=true");
  const open = alerts.filter((a) => !a.resolved_at), past = alerts.filter((a) => a.resolved_at);
  view().innerHTML = `
    <h1>Alerts</h1>
    ${open.length ? `<ul class="alerts">${open.map((a) => alertItem(a)).join("")}</ul>` : `<section class="card"><p>Nothing needs your attention.</p></section>`}
    ${past.length ? `<h2>Earlier</h2><ul class="alerts">${past.slice(0, 50).map((a) => alertItem(a, false)).join("")}</ul>` : ""}`;
  bindAcks(view());
}

function sparkline(points, unit, height = 140) {
  if (points.length < 2) return `<p class="muted small">Not enough data yet.</p>`;
  const width = 600, pad = 28;
  const xs = points.map((p) => p.at), ys = points.map((p) => p.value);
  const x0 = Math.min(...xs), x1 = Math.max(...xs);
  let y0 = Math.min(...ys), y1 = Math.max(...ys);
  if (y1 - y0 < 1) { y0 -= 0.5; y1 += 0.5; }
  const sx = (x) => pad + (x - x0) / (x1 - x0 || 1) * (width - pad - 4);
  const sy = (y) => 6 + (1 - (y - y0) / (y1 - y0)) * (height - 26);
  const path = points.map((p, i) => `${i ? "L" : "M"}${sx(p.at).toFixed(1)},${sy(p.value).toFixed(1)}`).join("");
  const last = points[points.length - 1];
  return `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Chart, latest ${last.value}${unit}">
    <line x1="${pad}" x2="${width}" y1="${sy(y1)}" y2="${sy(y1)}" class="grid"/>
    <line x1="${pad}" x2="${width}" y1="${sy(y0)}" y2="${sy(y0)}" class="grid"/>
    <text x="0" y="${sy(y1) + 4}" class="axis">${y1.toFixed(0)}</text>
    <text x="0" y="${sy(y0) + 4}" class="axis">${y0.toFixed(0)}</text>
    <text x="${pad}" y="${height - 4}" class="axis">${esc(clock(x0))}</text>
    <text x="${width}" y="${height - 4}" class="axis end">${esc(clock(x1))}</text>
    <path d="${path}" class="line"/>
    <circle cx="${sx(last.at)}" cy="${sy(last.value)}" r="4" class="dot"/>
  </svg>`;
}

async function deviceView(id, hours = 24) {
  setTab("sensors");
  const data = await loadOverview();
  const device = data.devices.find((d) => d.id === id);
  if (!device) { view().innerHTML = `<section class="card"><p>Sensor not found.</p><a href="#sensors">Back</a></section>`; return; }
  const kinds = Object.keys(device.latest);
  const series = await Promise.all(["temperature_c", "humidity_pct"].filter((k) => kinds.includes(k))
    .map((k) => api(`/api/devices/${encodeURIComponent(id)}/history?kind=${k}&hours=${hours}`)));
  const events = await Promise.all(["leak", "contact_open", "motion"].filter((k) => kinds.includes(k))
    .map((k) => api(`/api/devices/${encodeURIComponent(id)}/history?kind=${k}&hours=${hours}`)));
  const labels = { temperature_c: ["Temperature", "°C"], humidity_pct: ["Humidity", "%"] };
  const changes = [];
  events.forEach((e) => { let prev; e.points.forEach((p) => { if (p.value !== prev) changes.push({ kind: e.kind, ...p }); prev = p.value; }); });
  changes.sort((a, b) => b.at - a.at);
  const word = { leak: ["Dry", "Water detected"], contact_open: ["Closed", "Opened"], motion: ["Still", "Motion"] };
  view().innerHTML = `
    <a href="#sensors" class="back">‹ Sensors</a>
    <div class="row between"><h1>${KIND_ICON[device.kind] || ""} ${esc(device.name)}</h1><span class="status ${device.status}">${STATUS_TEXT[device.status]}</span></div>
    <p class="muted">${esc(device.room)} · ${KIND_LABEL[device.kind]} · reports every ${device.interval_s} s · last heard ${ago(device.last_seen)} ${battery(device)}</p>
    <div class="values card">${valueChips(device)}</div>
    <div class="seg"><button data-hours="24" class="${hours === 24 ? "on" : ""}">24 hours</button><button data-hours="168" class="${hours === 168 ? "on" : ""}">7 days</button></div>
    ${series.map((s) => `<section class="card"><h2>${labels[s.kind][0]}</h2>${sparkline(s.points, labels[s.kind][1])}</section>`).join("")}
    ${events.length ? `<section class="card"><h2>Recent changes</h2>${changes.length ? `<ul class="plain">${changes.slice(0, 20).map((c) =>
      `<li><span class="muted">${esc(clock(c.at))}</span> · ${word[c.kind][c.value ? 1 : 0]}</li>`).join("")}</ul>` : `<p class="muted">No changes in this period.</p>`}</section>` : ""}
    <section class="card">
      <h2>Manage</h2>
      <form id="edit" class="form inline">
        <label>Name<input name="name" value="${esc(device.name)}" maxlength="60" required></label>
        <label>Room<input name="room" value="${esc(device.room)}" maxlength="40"></label>
        <button>Save</button>
      </form>
      <div class="row gap">
        <button id="repair" class="ghost">Re-pair (new key)</button>
        <button id="remove" class="danger">Remove sensor</button>
      </div>
      <div id="pairing"></div>
    </section>`;
  view().querySelectorAll("[data-hours]").forEach((b) => b.addEventListener("click", () => deviceView(id, Number(b.dataset.hours))));
  $("#edit").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try { await api(`/api/devices/${encodeURIComponent(id)}`, { method: "PATCH", body: { name: form.get("name"), room: form.get("room") } }); toast("Saved"); }
    catch (error) { toast(error.message, true); }
  });
  $("#repair").addEventListener("click", async () => {
    try { showPairing($("#pairing"), await api(`/api/devices/${encodeURIComponent(id)}/repair`, { method: "POST", body: {} })); }
    catch (error) { toast(error.message, true); }
  });
  $("#remove").addEventListener("click", async (event) => {
    const button = event.target;
    if (button.dataset.confirm !== "1") { button.dataset.confirm = "1"; button.textContent = "Tap again to remove"; return; }
    try { await api(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Sensor removed; its key no longer works"); location.hash = "#sensors"; }
    catch (error) { toast(error.message, true); }
  });
}

function showPairing(root, pairing) {
  root.innerHTML = `
    <div class="pairing">
      <p>Enter this code in the sensor's setup page, or scan it with the setup tool. It works once and expires at
      ${new Date(pairing.expires_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.</p>
      <div class="code">${esc(pairing.code)}</div>
      <div class="qr">${pairing.qr_svg}</div>
      <p class="small muted">Hub address in the code: ${esc(pairing.hub)}</p>
    </div>`;
}

async function sensorsView() {
  setTab("sensors");
  const data = await loadOverview();
  view().innerHTML = `
    <h1>Sensors</h1>
    <div class="list">${data.devices.map((d) => `
      <a class="card row between" href="#device/${encodeURIComponent(d.id)}">
        <span>${KIND_ICON[d.kind] || "◎"} <strong>${esc(d.name)}</strong> <span class="muted small">${esc(d.room)}</span></span>
        <span class="status ${d.status}">${STATUS_TEXT[d.status]}</span>
      </a>`).join("") || `<p class="muted">No sensors yet.</p>`}</div>
    <section class="card">
      <h2>Add a sensor</h2>
      <form id="add" class="form">
        <label>Name<input name="name" placeholder="Kitchen sink" maxlength="60" required></label>
        <label>Room<input name="room" placeholder="Kitchen" maxlength="40"></label>
        <label>Type<select name="kind">${Object.entries(KIND_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></label>
        <label>Reports every<select name="interval_s"><option value="60">1 minute</option><option value="300" selected>5 minutes</option><option value="900">15 minutes</option></select></label>
        <button class="primary">Create pairing code</button>
      </form>
      <div id="pairing"></div>
    </section>`;
  $("#add").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      const result = await api("/api/devices", { method: "POST", body: {
        name: form.get("name"), room: form.get("room"), kind: form.get("kind"), interval_s: Number(form.get("interval_s")) } });
      showPairing($("#pairing"), result);
      event.target.reset();
    } catch (error) { toast(error.message, true); }
  });
}

async function settingsView() {
  setTab("settings");
  const [settings, audit, log] = await Promise.all([api("/api/settings"), api("/api/audit"), api("/api/notify/log")]);
  const pushSupported = "serviceWorker" in navigator && "PushManager" in window && state.me.push_key;
  view().innerHTML = `
    <h1>Settings</h1>
    <section class="card">
      <h2>Phone notifications</h2>
      ${pushSupported ? `<button id="push" class="primary">Turn on notifications on this device</button>`
        : `<p class="small muted">Push needs the dashboard opened over HTTPS (for example through Tailscale) and, on iPhone, added to the Home Screen first.</p>`}
      <form id="ntfy" class="form inline">
        <label>ntfy topic URL (optional)<input name="ntfy_url" value="${esc(settings.ntfy_url)}" placeholder="https://ntfy.sh/your-secret-topic"></label>
        <button>Save</button>
      </form>
      <label class="inline-label">Notify me about
        <select id="min-sev">${["critical", "warning", "info"].map((s) => `<option value="${s}" ${settings.notify_min_severity === s ? "selected" : ""}>${{ critical: "urgent only", warning: "urgent and warnings", info: "everything" }[s]}</option>`).join("")}</select>
      </label>
      <button id="test" class="ghost">Send a test notification</button>
      ${log.sent.length ? `<details><summary class="small">Recent deliveries</summary><ul class="plain small">${log.sent.slice(0, 10).map((s) =>
        `<li>${esc(clock(s.at))} · ${esc(s.title)} · ${esc(JSON.stringify(s.outcome))}</li>`).join("")}</ul></details>` : ""}
    </section>
    <section class="card">
      <h2>Alert thresholds</h2>
      <form id="thresholds" class="form grid2">
        <label>Too cold below (°C)<input name="temp_low_c" type="number" step="0.5" value="${settings.temp_low_c}"></label>
        <label>Too hot above (°C)<input name="temp_high_c" type="number" step="0.5" value="${settings.temp_high_c}"></label>
        <label>Humid above (%)<input name="humidity_high_pct" type="number" step="1" value="${settings.humidity_high_pct}"></label>
        <label>Battery low below (V)<input name="battery_low_v" type="number" step="0.05" value="${settings.battery_low_v}"></label>
        <label>Door left open after (min)<input name="door_open_minutes" type="number" step="1" min="1" value="${settings.door_open_minutes}"></label>
        <button>Save thresholds</button>
      </form>
    </section>
    <section class="card">
      <h2>Audit log</h2>
      <p class="small ${audit.verification.intact ? "ok-text" : "error"}">${audit.verification.intact
        ? `✓ ${audit.verification.entries} entries, hash chain verified`
        : `✗ Hash chain broken at entry ${audit.verification.broken_at}: the log was altered`}</p>
      <ul class="plain small audit">${audit.entries.slice(0, 30).map((e) =>
        `<li><span class="muted">${esc(clock(e.at))}</span> ${esc(e.actor)} · ${esc(e.action)}</li>`).join("")}</ul>
    </section>
    <section class="card row between">
      <span class="muted small">Signed in as ${esc(state.me.user)}${state.me.ca_fingerprint ? `<br>Hub CA ${esc(state.me.ca_fingerprint.slice(0, 23))}…` : ""}</span>
      <button id="logout" class="ghost">Sign out</button>
    </section>`;
  const save = async (body, message) => {
    try { await api("/api/settings", { method: "PATCH", body }); toast(message); } catch (error) { toast(error.message, true); }
  };
  $("#ntfy").addEventListener("submit", (e) => { e.preventDefault(); save({ ntfy_url: new FormData(e.target).get("ntfy_url").trim() }, "Saved"); });
  $("#min-sev").addEventListener("change", (e) => save({ notify_min_severity: e.target.value }, "Saved"));
  $("#thresholds").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = new FormData(e.target), body = {};
    ["temp_low_c", "temp_high_c", "humidity_high_pct", "battery_low_v"].forEach((k) => (body[k] = Number(f.get(k))));
    body.door_open_minutes = Math.round(Number(f.get("door_open_minutes")));
    save(body, "Thresholds saved");
  });
  $("#test").addEventListener("click", async () => {
    try { await api("/api/notify/test", { method: "POST", body: {} }); toast("Test sent"); } catch (error) { toast(error.message, true); }
  });
  $("#logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST", body: {} }); showLogin(); });
  if (pushSupported) $("#push").addEventListener("click", enablePush);
}

async function enablePush() {
  try {
    const permission = await Notification.requestPermission();
    if (permission !== "granted") { toast("Notifications were not allowed", true); return; }
    const registration = await navigator.serviceWorker.ready;
    const key = Uint8Array.from(atob(state.me.push_key.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    await api("/api/push/subscribe", { method: "POST", body: subscription.toJSON() });
    toast("Notifications are on for this device");
  } catch (error) { toast(error.message, true); }
}

// ---------- routing and live updates ----------
let rendering = false, pending = false;
async function refresh() {
  if (rendering) { pending = true; return; }
  rendering = true;
  try {
    const [route, arg] = (location.hash.slice(1) || "home").split("/");
    const active = document.activeElement;
    // Don't redraw a page while someone is typing in it.
    if (active && ["INPUT", "SELECT", "TEXTAREA"].includes(active.tagName) && view().contains(active)) return;
    if (route === "alerts") await alertsView();
    else if (route === "sensors") await sensorsView();
    else if (route === "settings") await settingsView();
    else if (route === "device") await deviceView(decodeURIComponent(arg || ""));
    else await homeView();
  } catch (error) {
    if (error.message !== "signed out") toast(error.message, true);
  } finally {
    rendering = false;
    if (pending) { pending = false; refresh(); }
  }
}

let stream;
function connectStream() {
  if (stream) stream.close();
  stream = new EventSource("/api/stream");
  let timer;
  stream.addEventListener("changed", () => {
    $("#live").classList.add("on");
    clearTimeout(timer);
    timer = setTimeout(() => { const r = location.hash.slice(1) || "home"; if (!r.startsWith("settings") && !r.startsWith("sensors")) refresh(); }, 300);
  });
  stream.onerror = () => $("#live").classList.remove("on");
}

async function start() {
  try { state.me = await api("/api/me"); } catch (_) { return; }
  $("#product").textContent = state.me.product;
  document.title = state.me.product;
  $("#tabs").hidden = false;
  connectStream();
  refresh();
}

window.addEventListener("hashchange", refresh);
setInterval(() => { if (!document.hidden && (location.hash || "#home") === "#home") refresh(); }, 60000);
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
start();
