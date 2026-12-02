/* SOC Copilot dashboard (R7). Vanilla JavaScript: no framework, no build step.
 *
 * Data flow
 *   1. Open the event stream (GET /api/stream, Server-Sent Events).
 *   2. When it is open, fetch the full snapshot (GET /api/state).
 *   3. Apply every streamed StreamEvent in `seq` order. Events that arrive while the
 *      snapshot is loading are buffered; if a gap in `seq` shows that events were
 *      missed, the snapshot is simply loaded again.
 *   Live mode and offline replay (R7.5) send the same events, so this one page serves both.
 *
 * Layout: top bar; attack graph (left) and the analyst's panel (right: every pending
 * containment decision first, then the selected incident, in tabs); the alert stream;
 * a status bar.
 *
 * Security (R9.1): alert fields can be written by an attacker (user agents, file names,
 * command lines...). All data is put on the page with createElement + textContent, and
 * nothing is ever assigned to innerHTML, so text that looks like HTML or script is shown
 * as plain text. Untrusted fields are visibly labelled in the alert detail view.
 */
'use strict';

// ------------------------------------------------------------------ page state

const S = {
  ready: false,           // snapshot loaded? (until then stream events are buffered)
  buffer: [],             // events received while the snapshot was loading
  lastSeq: 0,             // seq of the last applied event
  mode: 'live',
  title: 'SOC Copilot',
  untrusted: [],          // names of attacker-controllable alert fields (from the server)
  counters: { received: 0, kept: 0, set_aside: 0 },
  spend: {},
  status: {},
  hosts: {},              // name -> {name, ip, role}
  hostOrder: [],          // configured hosts first, then hosts seen in incidents
  isolated: new Set(),    // hosts isolated by the approval gate
  alerts: [],             // recent triaged alerts, oldest first
  alertIds: new Set(),
  incidents: {},          // id -> Incident
  analyses: {},           // incident id -> latest IncidentAnalysis
  proposals: {},          // id -> ContainmentProposal
  audit: [],              // AuditEvents, oldest first
  reached: {},            // proposal id -> time it reached the analyst (its proposal_created event)
  selected: null,         // selected incident id
  userPicked: false,      // the analyst clicked an incident tab: stop auto-selecting
  reasons: {},            // proposal id -> reject reason being typed
  replayTime: null,       // replay clock: time of the last replayed alert
  tab: 'chain',           // incident view tab: 'chain' | 'report' | 'audit'
  injOpen: false,         // injection warning expanded to show the flagged text?
};

const MAX_ALERTS = 2000;  // same limit as the server's DashboardState
const MAX_ROWS = 150;     // rows shown per alert column
const SEVERITY = { clean: 0, suspicious: 1, compromised: 2 };
const FALLBACK_UNTRUSTED = ['full_log', 'user', 'command', 'file_path', 'url', 'user_agent', 'extra'];

// Fixed slots of the two-column host grid, so hosts never jump around on the projector.
// Other hosts follow in the order they were first seen.
const SLOTS = ['web-01', 'db-01', 'ws-01', 'sink-01'];

const AUDIT_TEXT = {
  proposal_created: 'proposed',
  proposal_refused: 'refused',
  approved: 'approved',
  rejected: 'rejected',
  executed: 'executed',
  execution_failed: 'failed',
  reverted: 'reconnected',
};

// Colour class of each audit kind; everything else (refused, rejected, failed) is a warning.
const AUDIT_CLASS = { proposal_created: 'proposed', approved: 'approved', executed: 'executed', reverted: 'executed' };

// Containment rows: what happened to a proposal that is no longer waiting.
const CONTAINMENT = {
  executed: { chip: 'ISOLATED', title: (t) => `${t} isolated` },
  approved: { chip: 'APPROVED', title: (t) => `Isolating ${t}` },
  rejected: { chip: 'REJECTED', title: (t) => `Isolation of ${t} rejected` },
  reverted: { chip: 'RECONNECTED', title: (t) => `${t} reconnected` },
  refused: { chip: 'REFUSED', title: (t) => `Isolation of ${t} refused` },
  failed: { chip: 'FAILED', title: (t) => `Isolation of ${t} failed` },
};

const CONN_TEXT = { ok: 'Live stream connected', wait: 'Connecting…', lost: 'Reconnecting…' };

// ------------------------------------------------------------- small helpers

function $(id) {
  return document.getElementById(id);
}

/** Create an element. `text` is always set with textContent (never parsed as HTML). */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function ms(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? 0 : t;
}

function byTime(field) {
  return (a, b) => ms(a[field]) - ms(b[field]);
}

/** "14:05:32" in the browser's local time. */
function fmtTime(iso) {
  if (!iso) return '--:--:--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString('en-GB', { hour12: false });
}

/** "2:07" for a duration in milliseconds. */
function fmtDuration(msec) {
  const s = Math.max(0, Math.floor(msec / 1000));
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function unique(list) {
  return [...new Set(list)];
}

function isEmpty(value) {
  if (value === null || value === undefined || value === '') return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === 'object') return Object.keys(value).length === 0;
  return false;
}

function detailText(res) {
  const d = res.data && res.data.detail;
  if (typeof d === 'string') return d;
  return d ? JSON.stringify(d) : 'HTTP ' + res.status;
}

/** The page's "now": the time of the replayed alerts in replay, the wall clock live. */
function nowMs() {
  return S.mode === 'replay' ? ms(S.replayTime) : Date.now();
}

let toastTimer = null;
/** Short message under the top bar: 'error' (6 s), 'ok' or 'info' (4.2 s). */
function showToast(text, kind = 'error') {
  const t = $('toast');
  t.textContent = text;
  t.className = 'toast toast-' + kind;
  t.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, kind === 'error' ? 6000 : 4200);
}

function setConnection(kind) {
  $('conn').className = 'conn conn-' + kind;
  $('conn-text').textContent = CONN_TEXT[kind];
}

// Some parts of the page hold buttons and are redrawn often: during an attack the incidents
// change every second. Replacing a button between mouse-down and mouse-up swallows the click
// (found in the live containment test, 23 Nov), so those parts are only replaced when what
// they show has changed.
const shown = new Map(); // container -> key of what it shows

function nodeKey(node) {
  if (node.nodeType !== Node.ELEMENT_NODE) return node.textContent;
  let key = '<' + node.tagName + '.' + node.className + '|' + (node.title || '') + '|' + (node.getAttribute('style') || '') + '>';
  for (const child of node.childNodes) key += nodeKey(child);
  return key + '</>';
}

/** Put `nodes` into `box` unless it already shows the same thing. True if replaced. */
function swapIfChanged(box, nodes) {
  const key = nodes.map(nodeKey).join('');
  if (shown.get(box) === key) return false;
  shown.set(box, key);
  box.replaceChildren(...nodes);
  return true;
}

// ------------------------------------- render batching (at most every 50 ms)

const dirty = new Set();
let renderTimer = null;

/** Mark parts of the page for re-rendering; they are redrawn together within 50 ms.
 *  (A timer, not requestAnimationFrame: rAF pauses in background tabs.) */
function invalidate(...parts) {
  parts.forEach((p) => dirty.add(p));
  if (renderTimer === null) renderTimer = setTimeout(renderDirty, 50);
}

function renderDirty() {
  renderTimer = null;
  const parts = new Set(dirty);
  dirty.clear();
  if (parts.has('top')) renderTopBar();
  if (parts.has('graph')) renderGraph();
  if (parts.has('decisions')) renderDecisions();
  if (parts.has('incident') || parts.has('audit')) { renderIncidentTabs(); renderIncident(); }
  if (parts.has('containment') || parts.has('audit')) renderContainment();
  if (parts.has('alerts') || parts.has('graph')) renderAlerts(); // host dots follow the host states
}

// ------------------------------------------------- stream + snapshot loading

let source = null;

function connectStream() {
  setConnection('wait');
  source = new EventSource('/api/stream');
  // (Re)connected: reload the snapshot, then follow the stream.
  source.onopen = () => {
    setConnection('ok');
    loadState();
  };
  source.onmessage = (msg) => {
    let ev;
    try { ev = JSON.parse(msg.data); } catch (err) { return; }
    onStreamEvent(ev);
  };
  source.onerror = () => {
    S.ready = false; // buffer until the snapshot is reloaded after reconnecting
    setConnection('lost');
    if (source.readyState === EventSource.CLOSED) setTimeout(connectStream, 3000);
  };
}

let loadToken = 0;

async function loadState() {
  const token = ++loadToken;
  S.ready = false;
  let snap;
  try {
    const res = await fetch('/api/state', { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    snap = await res.json();
  } catch (err) {
    if (token === loadToken) {
      showToast('Could not load the dashboard state: ' + err.message);
      setTimeout(() => { if (token === loadToken) loadState(); }, 3000);
    }
    return;
  }
  if (token !== loadToken) return; // a newer reload started meanwhile
  applySnapshot(snap);
  const buffered = S.buffer;
  S.buffer = [];
  S.ready = true;
  buffered.forEach(onStreamEvent);
}

function applySnapshot(snap) {
  S.lastSeq = snap.last_seq || 0;
  S.mode = snap.mode || 'live';
  S.title = snap.title || 'SOC Copilot';
  S.untrusted = snap.untrusted_fields || FALLBACK_UNTRUSTED;
  S.counters = snap.counters || { received: 0, kept: 0, set_aside: 0 };
  S.spend = snap.spend || {};
  S.status = snap.status || {};
  S.hosts = {};
  S.hostOrder = [];
  S.isolated = new Set();
  for (const h of snap.hosts || []) {
    addHost(h.name, h.ip, h.role);
    if (h.isolated) S.isolated.add(h.name);
  }
  S.alerts = snap.alerts || [];
  S.alertIds = new Set(S.alerts.map((t) => t.alert && t.alert.id));
  S.incidents = snap.incidents || {};
  S.analyses = snap.analyses || {};
  S.proposals = snap.proposals || {};
  S.audit = snap.audit || [];
  S.reached = {};
  S.audit.forEach(noteReached);
  for (const inc of Object.values(S.incidents)) (inc.hosts || []).forEach((h) => addHost(h));
  if (S.alerts.length && S.alerts[S.alerts.length - 1].alert) {
    S.replayTime = S.alerts[S.alerts.length - 1].alert.ts;
  }
  document.body.classList.toggle('replay', S.mode === 'replay');
  autoSelectIncident();
  invalidate('top', 'graph', 'decisions', 'incident', 'containment', 'alerts');
}

/** Apply one StreamEvent in seq order (or buffer it, or resync on a gap). */
function onStreamEvent(ev) {
  if (!S.ready) {
    if (S.buffer.length < 10000) S.buffer.push(ev);
    return;
  }
  if (ev.seq <= S.lastSeq) return;          // already part of the snapshot
  if (ev.seq > S.lastSeq + 1) {             // missed events: reload the snapshot
    loadState();
    return;
  }
  S.lastSeq = ev.seq;
  applyEvent(ev);
}

function applyEvent(ev) {
  const d = ev.data;
  switch (ev.type) {
    case 'alert': addAlert(d); break;
    case 'incident': setIncident(d); break;
    case 'analysis': setAnalysis(d); break;
    case 'proposal': setProposal(d); break;
    case 'audit': addAudit(d); break;
    case 'host_state': setHostState(d); break;
    case 'spend': S.spend = d; invalidate('top'); break;
    case 'status': Object.assign(S.status, d); invalidate('top'); break;
    default: break;
  }
}

// ------------------------------------------------------ applying one event

function addHost(name, ip, role) {
  if (!name || S.hosts[name]) return;
  S.hosts[name] = { name, ip: ip || '', role: role || '' };
  S.hostOrder.push(name);
}

const rowArrived = new Map(); // alert id -> when it arrived over the stream (row highlight)

function addAlert(t) {
  const id = t.alert && t.alert.id;
  if (!id || S.alertIds.has(id)) return; // malformed or duplicate (same rule as the server)
  S.counters.received += 1;
  if (t.kept) S.counters.kept += 1; else S.counters.set_aside += 1;
  S.alerts.push(t);
  S.alertIds.add(id);
  while (S.alerts.length > MAX_ALERTS) S.alertIds.delete(S.alerts.shift().alert.id);
  S.replayTime = t.alert.ts;
  if (rowArrived.size > 500) rowArrived.clear();
  rowArrived.set(id, performance.now());
  invalidate('top', 'alerts');
}

function setIncident(inc) {
  const old = S.incidents[inc.id];
  if (old && old.version > inc.version) return; // an older version arrived late
  S.incidents[inc.id] = inc;
  (inc.hosts || []).forEach((h) => addHost(h));
  autoSelectIncident();
  // Decisions too: their citation chips are numbered by the incident's current event order,
  // so they must be redrawn with it or the same "A19" would name different alerts.
  invalidate('graph', 'incident', 'decisions');
}

function setAnalysis(an) {
  const old = S.analyses[an.incident_id];
  if (old && old.incident_version > an.incident_version) return;
  S.analyses[an.incident_id] = an;
  invalidate('incident');
}

function setProposal(p) {
  S.proposals[p.id] = p;
  invalidate('decisions', 'containment', 'graph');
}

function noteReached(a) {
  if (a.kind === 'proposal_created') S.reached[a.proposal_id] = a.ts;
}

function addAudit(a) {
  S.audit.push(a);
  noteReached(a);
  invalidate('audit');
  updateWaitTimers();
}

function setHostState(d) {
  addHost(d.host);
  if (d.state === 'isolated') S.isolated.add(d.host); else S.isolated.delete(d.host);
  invalidate('graph');
}

// --------------------------------------- host states (same rule as state.py)

/** Most severe state any incident gives the host (the correlator decides, R5). */
function baseState(host) {
  let best = 'clean';
  for (const inc of Object.values(S.incidents)) {
    const st = (inc.host_states || {})[host];
    if (st in SEVERITY && SEVERITY[st] > SEVERITY[best]) best = st;
  }
  return best;
}

/** What the page shows: isolation by the approval gate overrides the state (R8). */
function hostState(host) {
  return S.isolated.has(host) ? 'isolated' : baseState(host);
}

function isEntryHost(host) {
  return Object.values(S.incidents).some((inc) => inc.entry_host === host);
}

/** Host name with a dot in the host's current state colour. */
function hostLabel(host, className) {
  const span = el('span', className || 'host-label');
  span.append(el('span', 'hdot st-' + hostState(host)), document.createTextNode(host || ''));
  return span;
}

// ------------------------------------------------------ attack graph (R7.1)
//
// One HTML card per host in a two-column grid, and the attacker's movement drawn over it
// as arrows from card to card. Cards are updated in place, never rebuilt, so a Reconnect
// button is not replaced under the analyst's mouse.

const cards = new Map();   // host name -> the parts of its card
let cardObserver = null;   // redraws the arrows whenever the grid or a card changes size

/** Movement edges of all incidents; the earliest first time wins for each host pair. */
function collectEdges() {
  const edges = new Map();
  for (const inc of Object.values(S.incidents)) {
    for (const e of inc.edges || []) {
      const key = e.src + '->' + e.dst;
      const old = edges.get(key);
      if (!old || ms(e.first_ts) < ms(old.first_ts)) edges.set(key, e);
    }
  }
  return [...edges.values()];
}

function slotOrder() {
  return SLOTS.filter((h) => S.hosts[h]).concat(S.hostOrder.filter((h) => !SLOTS.includes(h)));
}

/** Kept alerts in incidents per host (each alert once, even if two incidents hold it). */
function hostActivity() {
  const seen = new Set();
  const out = {};
  for (const inc of Object.values(S.incidents)) {
    for (const e of inc.events || []) {
      if (seen.has(e.alert_id)) continue;
      seen.add(e.alert_id);
      const h = out[e.host] || (out[e.host] = { n: 0, last: null });
      h.n += 1;
      if (!h.last || ms(e.ts) > ms(h.last)) h.last = e.ts;
    }
  }
  return out;
}

/** The executed proposal that isolated `host` (the most recent one), or null. */
function isolatingProposal(host) {
  let best = null;
  for (const p of Object.values(S.proposals)) {
    if (p.status === 'executed' && p.target === host && (!best || ms(p.decided_at) > ms(best.decided_at))) best = p;
  }
  return best;
}

function hostCard(name) {
  let c = cards.get(name);
  if (c) return c;
  const root = el('div', 'host-card');
  const top = el('div', 'hc-top');
  const chip = el('span', 'state-chip');
  const count = el('span', 'hc-count');
  top.append(chip, count);
  const nameRow = el('div', 'hc-name-row');
  const entry = el('span', 'entry-tag', 'ENTRY');
  entry.title = 'Entry point: first host with a serious alert (level 7+)';
  nameRow.append(el('span', 'hc-name', name), entry);
  const sub = el('div', 'hc-sub');
  const head = el('div', 'hc-head');
  head.append(top, nameRow, sub);
  const bottom = el('div', 'hc-bottom');
  root.append(head, bottom);
  c = { root, chip, count, entry, sub, bottom, subKey: null, bottomKey: null };
  cards.set(name, c);
  if (cardObserver) cardObserver.observe(root);
  return c;
}

function updateCard(c, name, activity, pendingTargets) {
  const host = S.hosts[name] || {};
  const state = hostState(name);
  c.root.className = 'host-card st-' + state;
  c.chip.textContent = state.toUpperCase();
  const act = activity[name];
  c.count.hidden = !act;
  if (act) {
    c.count.textContent = plural(act.n, 'alert');
    c.count.title = `${plural(act.n, 'kept alert')} in incidents · last ${fmtTime(act.last)}`;
  }
  c.entry.hidden = !isEntryHost(name);
  const subKey = (host.role || '') + '|' + (host.ip || '');
  if (subKey !== c.subKey) {
    c.subKey = subKey;
    c.sub.replaceChildren();
    if (host.role) c.sub.append(host.role);
    if (host.role && host.ip) c.sub.append(' · ');
    if (host.ip) c.sub.append(el('span', 'mono', host.ip));
  }
  // Bottom row: a waiting proposal for this host, or the Reconnect button once it is isolated.
  // Rebuilt only when that changes, so the button stays put while alerts keep arriving.
  const exec = S.isolated.has(name) ? isolatingProposal(name) : null;
  const pending = pendingTargets.has(name);
  const bottomKey = (pending ? 'pending' : '') + '|' + (exec ? exec.id : '');
  if (bottomKey !== c.bottomKey) {
    c.bottomKey = bottomKey;
    c.bottom.replaceChildren();
    if (pending) c.bottom.append(el('span', 'tag-proposed', 'Isolation proposed'));
    if (exec) c.bottom.append(reconnectButton(exec, 'Reconnect'));
  }
}

function renderGraph() {
  const graph = $('graph');
  const edges = collectEdges();
  edges.forEach((e) => { addHost(e.src); addHost(e.dst); });
  const activity = hostActivity();
  const pendingTargets = new Set(pendingProposals().map((p) => p.target));
  slotOrder().forEach((name, i) => {
    const c = hostCard(name);
    updateCard(c, name, activity, pendingTargets);
    if (graph.children[i] !== c.root) graph.insertBefore(c.root, graph.children[i] || null);
  });
  drawEdges();
}

let edgeNodes = [];
let edgeKey = '';

/** Arrows for the attacker's movement, over the host grid: from card border to card border,
 *  with the time first seen beside the line. Redrawn after every layout change. */
function drawEdges() {
  const graph = $('graph');
  const box = graph.getBoundingClientRect();
  const geo = [];
  for (const e of collectEdges()) {
    const a = cards.get(e.src);
    const b = cards.get(e.dst);
    if (!a || !b || !a.root.isConnected || !b.root.isConnected) continue;
    const ra = a.root.getBoundingClientRect();
    const rb = b.root.getBoundingClientRect();
    const c1 = { x: ra.left + ra.width / 2 - box.left, y: ra.top + ra.height / 2 - box.top };
    const c2 = { x: rb.left + rb.width / 2 - box.left, y: rb.top + rb.height / 2 - box.top };
    const dx = c2.x - c1.x;
    const dy = c2.y - c1.y;
    const len = Math.hypot(dx, dy);
    if (!len) continue;
    // Part of the centre-to-centre segment that lies inside a card: cut there, plus a gap.
    const inside = (r) => Math.min(dx ? r.width / 2 / Math.abs(dx) : Infinity, dy ? r.height / 2 / Math.abs(dy) : Infinity);
    const ux = dx / len;
    const uy = dy / len;
    const gap = 7;
    const t1 = inside(ra);
    const t2 = inside(rb);
    const g = {
      e, ux, uy,
      sx: c1.x + dx * t1 + ux * gap, sy: c1.y + dy * t1 + uy * gap,
      ex: c2.x - dx * t2 - ux * gap, ey: c2.y - dy * t2 - uy * gap,
    };
    if ((g.ex - g.sx) * ux + (g.ey - g.sy) * uy <= 0) continue; // cards too close for an arrow
    geo.push(g);
  }
  const key = JSON.stringify(geo.map((g) => [g.e.src, g.e.dst, g.e.first_ts, g.e.rule,
    Math.round(g.sx), Math.round(g.sy), Math.round(g.ex), Math.round(g.ey)]));
  if (key === edgeKey) return;
  edgeKey = key;
  edgeNodes.forEach((n) => n.remove());
  edgeNodes = [];
  for (const g of geo) {
    const length = Math.hypot(g.ex - g.sx, g.ey - g.sy);
    const deg = Math.atan2(g.ey - g.sy, g.ex - g.sx) * 180 / Math.PI;
    const line = el('div', 'edge-line');
    line.style.left = g.sx + 'px';
    line.style.top = (g.sy - 1.5) + 'px';
    line.style.width = Math.max(0, length - 12) + 'px'; // ends under the arrowhead
    line.style.transform = `rotate(${deg}deg)`;
    const head = el('div', 'edge-head');
    head.style.left = g.ex + 'px';
    head.style.top = g.ey + 'px';
    head.style.transform = `translate(-14px, -8px) rotate(${deg}deg)`;
    const first = fmtTime(g.e.first_ts);
    const label = el('div', 'edge-label', first);
    label.title = `${g.e.rule || 'movement'} · first seen ${first}`;
    graph.append(line, head, label);
    // Beside the line, never on it: above a horizontal edge, right of a vertical one.
    const nx = g.uy;
    const ny = -g.ux;
    const reach = 5 + Math.abs(nx) * label.offsetWidth / 2 + Math.abs(ny) * label.offsetHeight / 2;
    label.style.left = ((g.sx + g.ex) / 2 + nx * reach) + 'px';
    label.style.top = ((g.sy + g.ey) / 2 + ny * reach) + 'px';
    edgeNodes.push(line, head, label);
  }
}

function initGraph() {
  window.addEventListener('resize', drawEdges);
  if (window.ResizeObserver) {
    cardObserver = new ResizeObserver(() => drawEdges());
    cardObserver.observe($('graph'));
  }
}

// ------------------------------------------------------------------ top bar

function renderTopBar() {
  const cut = S.title.indexOf(' - ');
  $('brand-name').textContent = cut >= 0 ? S.title.slice(0, cut) : S.title;
  document.title = S.title;
  const replay = S.mode === 'replay';
  const run = replay && cut >= 0 ? S.title.slice(cut + 3) : '';
  $('run-name').textContent = run;
  $('run-name').title = run;
  $('mode-badge').className = 'mode-badge ' + (replay ? 'mode-replay' : 'mode-live');
  $('mode-text').textContent = replay ? 'REPLAY' : 'LIVE';
  $('clock-label').textContent = replay ? 'REPLAY TIME' : 'LOCAL TIME';

  $('count-received').textContent = S.counters.received;
  $('count-kept').textContent = S.counters.kept;
  $('count-aside').textContent = S.counters.set_aside;

  const total = Number(S.spend.total_usd || 0);
  const cap = Number(S.spend.cap_usd || 0);
  const calls = Number(S.spend.calls || 0);
  $('spend').classList.toggle('warn', cap > 0 && total >= 0.8 * cap);
  $('spend-total').textContent = '$' + total.toFixed(2);
  $('spend-rest').textContent = (cap ? ` / $${cap.toFixed(2)}` : '') + ' · ' + plural(calls, 'call');
  $('spend-meter').hidden = !cap;
  $('spend-fill').style.width = cap ? Math.min(100, (total / cap) * 100) + '%' : '0';

  $('replay-controls').hidden = !replay;
  document.querySelectorAll('[data-replay]').forEach((b) => {
    const playing = S.status.replay_playing;
    b.classList.toggle('active', (b.dataset.replay === 'play') === Boolean(playing) && playing !== undefined);
  });
  document.querySelectorAll('[data-speed]').forEach((b) => {
    b.classList.toggle('active', Number(b.dataset.speed) === Number(S.status.replay_speed));
  });

  // Status bar: what the pipeline is doing. A message that is not the usual "Live: ..." line
  // (e.g. "Replay finished. Decisions can still be made.") is shown brighter.
  const msg = S.status.message || '';
  const m = $('status-msg');
  m.textContent = msg;
  m.title = msg;
  m.classList.toggle('plain', msg !== '' && !msg.startsWith('Live:'));
  tickClock(); // the replay clock moves with every replayed alert, not once a second
}

function tickClock() {
  $('clock').textContent = S.mode === 'replay' ? fmtTime(S.replayTime) : fmtTime(new Date().toISOString());
  updateWaitTimers();
}

// ------------------------------------------- containment decisions (R8)

/** Pending proposals of all incidents, oldest first. */
function pendingProposals() {
  return Object.values(S.proposals).filter((p) => p.status === 'pending').sort(byTime('created_at'));
}

/** When a proposal reached the analyst: its proposal_created audit event. Its own stamp is
 *  the time its analysis started, a few seconds earlier; it is the fallback. */
function reachedAt(p) {
  return S.reached[p.id] || p.created_at;
}

/** Start of a decision card's waiting timer, on the same clock as nowMs(). In a replay the
 *  gate's audit events carry the wall-clock time of the replay session, while the page's clock
 *  is the recorded time, so the proposal's own (recorded) stamp is used. */
function waitingSince(p) {
  return S.mode === 'replay' ? p.created_at : reachedAt(p);
}

/** Latest audit event of one kind for a proposal, or null. */
function auditEvent(proposalId, kind) {
  for (let i = S.audit.length - 1; i >= 0; i--) {
    const a = S.audit[i];
    if (a.proposal_id === proposalId && a.kind === kind) return a;
  }
  return null;
}

/** "analyst:alice" -> "alice" */
function actorName(actor) {
  return String(actor || '').replace(/^analyst:/, '') || 'analyst';
}

/** One card per pending proposal, whatever incident is selected, so the question is never
 *  out of sight. Kept on top of the panel, above the incident. */
function renderDecisions() {
  swapIfChanged($('decisions'), pendingProposals().map(decisionCard));
  updateWaitTimers();
}

function decisionCard(p) {
  const inc = S.incidents[p.incident_id];
  const card = el('section', 'decision-card');
  card.setAttribute('aria-label', `Decision required: isolate ${p.target}?`);
  const head = el('div', 'dc-head');
  const wait = el('span', 'dc-wait'); // filled by updateWaitTimers (not part of the redraw check)
  wait.dataset.proposal = p.id;
  head.append(el('span', 'dc-label', 'DECISION REQUIRED'), wait, el('span', 'dc-ids', `${p.id} · ${p.incident_id}`));

  const rationale = el('p', 'dc-rationale', p.rationale);
  (p.alert_ids || []).forEach((id) => rationale.append(chip(id, inc)));

  const approve = el('button', 'btn-approve', 'Approve');
  const reject = el('button', 'btn-reject', 'Reject');
  approve.type = 'button';
  reject.type = 'button';
  const reason = el('input', 'dc-reason');
  reason.type = 'text';
  reason.maxLength = 500;
  reason.placeholder = 'Reason (optional)';
  reason.setAttribute('aria-label', `Reason for rejecting the isolation of ${p.target} (optional)`);
  reason.value = S.reasons[p.id] || '';
  reason.addEventListener('input', () => { S.reasons[p.id] = reason.value; });
  approve.addEventListener('click', () => decide(p.id, 'approve', '', [approve, reject]));
  reject.addEventListener('click', () => decide(p.id, 'reject', reason.value, [approve, reject]));
  const actions = el('div', 'dc-actions');
  actions.append(approve, reject, reason);

  const foot = el('div', 'dc-foot', `Disconnects ${p.target} from the range network. Reversible with Reconnect. Deciding as `);
  foot.append(el('b', null, analystName()), '.');

  card.append(head, el('div', 'dc-title', `Isolate ${p.target} from the network?`), rationale, actions, foot);
  return card;
}

/** "waiting 0:27": how long each open question has waited. Changes only the timers' text. */
function updateWaitTimers() {
  const now = nowMs();
  document.querySelectorAll('#decisions .dc-wait').forEach((node) => {
    const p = S.proposals[node.dataset.proposal];
    if (p) node.textContent = 'waiting ' + fmtDuration(now - ms(waitingSince(p)));
  });
}

/** Proposals of the selected incident that are no longer waiting, newest first. */
function renderContainment() {
  const list = Object.values(S.proposals)
    .filter((p) => p.incident_id === S.selected && p.status !== 'pending')
    .sort((a, b) => ms(b.decided_at || b.created_at) - ms(a.decided_at || a.created_at));
  swapIfChanged($('containment'), list.map(containmentRow));
}

function containmentRow(p) {
  const kind = CONTAINMENT[p.status] || { chip: String(p.status).toUpperCase(), title: (t) => `Isolation of ${t}` };
  const row = el('div', 'cont-row st-' + p.status);
  row.append(el('span', 'cont-chip', kind.chip), el('b', 'cont-title', kind.title(p.target)),
    el('span', 'cont-trail', containmentTrail(p)));
  if (p.status === 'executed') row.append(reconnectButton(p, 'Reconnect ' + p.target));
  return row;
}

/** "proposed 21:55:19 · approved by analyst 21:55:41 · reconnected 21:57:02" */
function containmentTrail(p) {
  const parts = ['proposed ' + fmtTime(reachedAt(p))];
  if (['approved', 'executed', 'failed', 'reverted'].includes(p.status)) {
    const ok = auditEvent(p.id, 'approved');
    parts.push(`approved by ${actorName(ok ? ok.actor : p.decided_by)} ${fmtTime(ok ? ok.ts : p.decided_at)}`);
  }
  if (p.status === 'rejected') parts.push(`rejected by ${actorName(p.decided_by)} ${fmtTime(p.decided_at)}`);
  if (p.status === 'reverted') {
    const back = auditEvent(p.id, 'reverted');
    if (back) parts.push('reconnected ' + fmtTime(back.ts));
  }
  if ((p.status === 'refused' || p.status === 'failed') && p.result) parts.push(p.result);
  return parts.join(' · ');
}

function reconnectButton(p, label) {
  const b = el('button', 'btn-reconnect', label);
  b.type = 'button';
  b.title = `Reconnect ${p.target} to the range network with its address (${p.id})`;
  b.dataset.revert = p.id;
  b.addEventListener('click', () => decide(p.id, 'revert', '', [b]));
  return b;
}

/** Send the analyst's decision. Only the server's approval gate can execute anything. */
async function decide(proposalId, action, reason, buttons) {
  // The same Reconnect can be on the host card and in the containment row: disable both.
  const twins = [...document.querySelectorAll('[data-revert]')].filter((b) => b.dataset.revert === proposalId);
  const all = unique([...buttons, ...(action === 'revert' ? twins : [])]);
  all.forEach((b) => { b.disabled = true; });
  const url = '/api/proposals/' + encodeURIComponent(proposalId) + '/' + action;
  const res = await postJSON(url, { analyst: analystName(), reason: reason || '' });
  if (!res.ok) {
    showToast(`Could not ${action} ${proposalId}: ${detailText(res)}`);
    all.forEach((b) => { b.disabled = false; });
    return;
  }
  const p = res.data;
  setProposal(p); // the same update also arrives over the stream
  if (action === 'approve') {
    if (p.status === 'executed') showToast(`${p.target} isolated. Reconnect is on its host card.`, 'ok');
    else if (p.status === 'refused' || p.status === 'failed') showToast(`Isolation of ${p.target} ${p.status}: ${p.result || 'no detail'}`);
    else showToast(`Isolation of ${p.target} approved.`, 'info');
  } else if (action === 'reject') {
    const why = (reason || '').trim();
    showToast(`Isolation of ${p.target} rejected${why ? ': ' + why : ''}.`, 'info');
  } else if (p.status === 'reverted') {
    showToast(`${p.target} reconnected with its address.`, 'info');
  } else { // reconnecting failed: the host is still isolated (see ApprovalGate.revert)
    showToast(`Could not reconnect ${p.target}: ${p.result || 'no detail'}`);
    all.forEach((b) => { b.disabled = false; });
  }
}

// ---------------------------------------------------- incident view (R7.3)

function selectIncident(id, byUser) {
  if (byUser) S.userPicked = true;
  if (S.selected !== id) {
    S.selected = id;
    invalidate('incident', 'containment');
  }
}

/** Decisions are shown for every incident, so follow the most recently updated open
 *  incident (else the most recently updated one), until the analyst picks a tab. */
function autoSelectIncident() {
  if (S.userPicked && S.incidents[S.selected]) return;
  const list = Object.values(S.incidents).sort(byTime('updated_at'));
  const open = list.filter((inc) => inc.status === 'open');
  const pick = (open.length ? open : list)[(open.length ? open : list).length - 1];
  if (pick) selectIncident(pick.id, false);
}

function renderIncidentTabs() {
  const list = Object.values(S.incidents).sort(byTime('opened_at'));
  swapIfChanged($('incident-tabs'), list.map((inc) => {
    const on = inc.id === S.selected;
    const tab = el('button', 'inc-tab' + (on ? ' active' : ''));
    tab.type = 'button';
    tab.setAttribute('aria-pressed', String(on));
    tab.append(el('b', null, inc.id), el('span', 'muted', `${plural((inc.hosts || []).length, 'host')} · ${inc.status}`));
    tab.addEventListener('click', () => selectIncident(inc.id, true));
    return tab;
  }));
}

/** Correlation rule names (R5) from the rule trace, e.g. "lateral-src-ip".
 *  Lines copied in by a merge start with "[INC-0002] "; that prefix is skipped. */
function ruleNames(trace) {
  return unique((trace || []).map((t) => {
    const line = String(t).replace(/^\[[^\]]*\]\s*/, '');
    return (line.match(/^[a-z][a-z0-9-]*/i) || [line])[0];
  }));
}

function renderIncident() {
  const inc = S.incidents[S.selected];
  const an = inc ? S.analyses[inc.id] : null;
  $('empty-state').hidden = Boolean(inc);
  $('tabbar').hidden = !inc;
  renderIncidentHead(inc, an);
  renderInjection(an);
  renderTabBar(an);
  renderTabContent(inc, an);
}

function sevChip(severity) {
  return el('span', 'sev-chip sev-' + severity, String(severity).toUpperCase());
}

function renderIncidentHead(inc, an) {
  const box = $('incident-head');
  if (!inc) { box.replaceChildren(); return; }
  const row = el('div', 'ih-row');
  row.append(el('h2', null, inc.id), el('span', 'status-chip', String(inc.status).toUpperCase()));
  if (an && an.report && an.report.severity) row.append(sevChip(an.report.severity));
  row.append(el('span', 'ih-meta', `v${inc.version} · entry ${inc.entry_host} · ${plural((inc.events || []).length, 'alert')}`));
  const nodes = [row];
  const rules = ruleNames(inc.rule_trace);
  if (rules.length || an) {
    const line = el('div', 'ih-line');
    if (rules.length) line.append('Correlation: ' + rules.join(' · '));
    if (rules.length && an) line.append(' · ');
    if (an) line.append('Analysis: ', el('span', 'mono', an.engine), ` (v${an.incident_version})`);
    nodes.push(line);
  }
  if (an && an.incident_version < inc.version) {
    nodes.push(el('div', 'ih-stale', `The incident has grown since v${an.incident_version}; a new analysis follows.`));
  }
  box.replaceChildren(...nodes);
}

/** Warning when the verifier found instruction-like text in untrusted fields (R9). */
function renderInjection(an) {
  const box = $('injection-banner');
  const flags = (an && an.injection_flags) || [];
  box.hidden = flags.length === 0;
  if (!flags.length) { swapIfChanged(box, []); return; }
  const text = el('span', 'inj-text');
  text.append(el('b', null, `Possible prompt injection in ${plural(flags.length, 'attacker-controlled field')}.`),
    ' Treated as data, never as instructions.');
  const toggle = el('button', 'inj-toggle', S.injOpen ? 'Hide' : 'Show text');
  toggle.type = 'button';
  toggle.setAttribute('aria-expanded', String(S.injOpen));
  toggle.addEventListener('click', () => { S.injOpen = !S.injOpen; invalidate('incident'); });
  const row = el('div', 'inj-row');
  row.append(el('span', 'tag-untrusted', 'UNTRUSTED'), text, toggle);
  const nodes = [row];
  if (S.injOpen) flags.slice(0, 5).forEach((f) => nodes.push(el('pre', 'inj-flag', f)));
  else nodes.push(el('div', 'inj-preview', flags[0]));
  swapIfChanged(box, nodes);
}

function renderTabBar(an) {
  document.querySelectorAll('#tabbar [data-tab]').forEach((b) => {
    const on = b.dataset.tab === S.tab;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', String(on));
  });
  const steps = an ? (an.narrative || []).length : 0;
  $('chain-n').textContent = steps ? String(steps) : '';
  $('audit-n').textContent = S.audit.length ? String(S.audit.length) : '';
}

function renderTabContent(inc, an) {
  let nodes = [];
  if (!inc) nodes = [];
  else if (S.tab === 'audit') nodes = auditView();
  else if (!an) nodes = [el('p', 'waiting', 'Waiting for the Copilot analysis…')];
  else if (S.tab === 'report') nodes = reportView(an, inc);
  else nodes = chainView(an, inc);
  swapIfChanged($('tab-content'), nodes);
}

/** Earliest time among the cited alerts of the incident, or null. */
function firstCitedTime(alertIds, inc) {
  const ids = new Set(alertIds || []);
  let first = null;
  for (const e of (inc && inc.events) || []) {
    if (ids.has(e.alert_id) && (!first || ms(e.ts) < ms(first))) first = e.ts;
  }
  return first;
}

/** The attack chain: a numbered timeline of the narrative steps, each with its evidence. */
function chainView(an, inc) {
  const steps = (an.narrative || []).slice().sort((a, b) => a.step - b.step);
  if (!steps.length) return [el('p', 'waiting', 'No narrative steps.')];
  const ol = el('ol', 'chain');
  steps.forEach((step, i) => {
    const problems = step.problems || [];
    const rail = el('div', 'rail');
    rail.append(el('span', 'step-no', step.step));
    if (i < steps.length - 1) rail.append(el('span', 'rail-line'));

    const meta = el('div', 'step-meta');
    if (step.tactic) meta.append(el('span', 'tactic', String(step.tactic).toUpperCase()));
    if (step.host) meta.append(hostLabel(step.host));
    const t = firstCitedTime(step.alert_ids, inc);
    if (t) meta.append(el('span', 'mono', fmtTime(t)));

    const text = el('div', 'step-text');
    text.append(el('span', 'claim-text' + (problems.length ? ' flagged' : ''), step.text));
    if (!step.verified && !problems.length) text.append(el('span', 'muted', ' (not verified)'));
    const evidence = el('div', 'evidence');
    (step.alert_ids || []).forEach((id) => evidence.append(chip(id, inc)));
    (step.technique_ids || []).forEach((tech) => evidence.append(el('span', 'technique', tech)));

    const body = el('div', 'step-body');
    body.append(meta, text, evidence);
    if (problems.length) body.append(el('div', 'problems', 'Flagged: ' + problems.join('; ')));
    const li = el('li', 'chain-step');
    li.append(rail, body);
    ol.append(li);
  });
  return [ol];
}

/** One report statement or recommendation, with its citation chips inline. */
function claimInline(claim, inc, text) {
  const problems = claim.problems || [];
  const div = el('div', 'rep-claim');
  div.append(el('span', 'claim-text' + (problems.length ? ' flagged' : ''), text === undefined ? claim.text : text));
  (claim.alert_ids || []).forEach((id) => div.append(chip(id, inc)));
  (claim.technique_ids || []).forEach((tech) => div.append(el('span', 'technique', tech)));
  if (!claim.verified && !problems.length) div.append(el('span', 'muted', ' (not verified)'));
  if (problems.length) div.append(el('div', 'problems', 'Flagged: ' + problems.join('; ')));
  return div;
}

const TEMPLATE_MARK = /^\[template\]\s*/i; // added by the deterministic floor (D23)

function reportView(an, inc) {
  const rep = an.report;
  if (!rep) return [el('p', 'waiting', 'This analysis has no report.')];
  const wrap = el('div', 'report');
  const title = el('div', 'rep-title');
  title.append(el('span', 'rep-name', rep.title), sevChip(rep.severity));
  wrap.append(title);
  for (const s of rep.sections || []) {
    const sec = el('section');
    sec.append(el('div', 'rep-label', String(s.title).toUpperCase()));
    (s.claims || []).forEach((c) => sec.append(claimInline(c, inc)));
    wrap.append(sec);
  }
  const recs = rep.recommendations || [];
  if (recs.length) {
    const sec = el('section');
    sec.append(el('div', 'rep-label recs-label', 'RECOMMENDATIONS'));
    const ol = el('ol', 'recs');
    recs.forEach((c, i) => {
      const fromTemplate = TEMPLATE_MARK.test(c.text);
      const body = claimInline(c, inc, fromTemplate ? c.text.replace(TEMPLATE_MARK, '') : c.text);
      if (fromTemplate) {
        const tag = el('span', 'tag-template', 'TEMPLATE');
        tag.title = 'Added by the deterministic floor: the model gave no verified recommendation (D23)';
        body.prepend(tag);
      }
      const li = el('li');
      li.append(el('span', 'rec-n', (i + 1) + '.'), body);
      ol.append(li);
    });
    sec.append(ol);
    wrap.append(sec);
  }
  // Claims that failed verification (R6.2): shown struck through, with their problems.
  const dropped = an.dropped_claims || [];
  if (dropped.length) {
    const box = el('section', 'dropped');
    box.append(el('div', 'rep-label', 'DROPPED · FAILED VERIFICATION'));
    dropped.forEach((c) => {
      const d = el('div', 'dropped-claim');
      d.append(el('span', 'claim-text flagged', c.text));
      if ((c.problems || []).length) d.append(el('div', 'problems', 'Flagged: ' + c.problems.join('; ')));
      box.append(d);
    });
    wrap.append(box);
  }
  return [wrap];
}

/** Citation chip: "A3" = third alert of the incident. Clicking it opens the alert (R7.3). */
function chip(alertId, inc) {
  const events = (inc && inc.events) || [];
  const idx = events.findIndex((e) => e.alert_id === alertId);
  const b = el('button', 'chip', idx >= 0 ? 'A' + (idx + 1) : alertId);
  b.type = 'button';
  b.title = idx >= 0 ? `${alertId} · ${events[idx].host} · ${events[idx].description}` : alertId;
  b.addEventListener('click', () => openAlert(alertId));
  return b;
}

// ---------------------------------------------------------- audit log (R8.4)

function auditView() {
  const nodes = [el('div', 'audit-caption', 'All proposals and decisions, newest first. Append-only.')];
  if (!S.audit.length) {
    nodes.push(el('p', 'waiting', 'No proposals or decisions yet.'));
    return nodes;
  }
  const ol = el('ol', 'audit');
  for (const a of S.audit.slice(-100).reverse()) { // newest first
    const kind = el('span');
    kind.append(el('span', 'kind-chip k-' + (AUDIT_CLASS[a.kind] || 'warn'), AUDIT_TEXT[a.kind] || a.kind));
    const what = el('span', 'audit-what');
    what.append(el('b', null, a.target), ' ', el('span', 'mono pid', a.proposal_id));
    const li = el('li');
    li.append(el('span', 'mono time', fmtTime(a.ts)), kind, what, el('span', 'actor', a.actor));
    if (a.detail) li.append(el('span', 'mono detail', a.detail));
    ol.append(li);
  }
  nodes.push(ol);
  return nodes;
}

// ------------------------------------------------------- alert stream (R7.2)

function renderAlerts() {
  const kept = [];
  const aside = [];
  for (let i = S.alerts.length - 1; i >= 0; i--) { // newest first
    const t = S.alerts[i];
    const list = t.kept ? kept : aside;
    if (list.length < MAX_ROWS) list.push(t);
    if (kept.length >= MAX_ROWS && aside.length >= MAX_ROWS) break;
  }
  const states = {};
  const stateOf = (h) => (h in states ? states[h] : (states[h] = hostState(h)));
  const now = performance.now();
  fillAlertRows($('kept-rows'), kept, 'Nothing kept yet.', stateOf, now);
  fillAlertRows($('aside-rows'), aside, 'Nothing set aside yet.', stateOf, now);
  $('kept-n').textContent = S.counters.kept;
  $('aside-n').textContent = S.counters.set_aside;
}

function levelClass(level) {
  if (level >= 10) return 'lvl lvl-high';
  if (level >= 7) return 'lvl lvl-mid';
  return 'lvl';
}

function fillAlertRows(box, list, emptyText, stateOf, now) {
  const rows = list.map((t) => alertRow(t, stateOf, now));
  if (!rows.length) rows.push(el('div', 'rows-empty', emptyText));
  box.replaceChildren(...rows);
}

function alertRow(t, stateOf, now) {
  const a = t.alert || {};
  const row = el('div', 'agrid arow');
  row.tabIndex = 0;
  row.setAttribute('role', 'button');
  row.title = a.rule_description || '';
  // Rows that just arrived fade in; a row redrawn mid-fade continues where it was.
  const arrived = rowArrived.get(a.id);
  if (arrived !== undefined) {
    const age = now - arrived;
    if (age < 1500) {
      row.classList.add('fresh');
      row.style.animationDelay = -Math.round(age) + 'ms';
    } else {
      rowArrived.delete(a.id);
    }
  }
  const host = el('span', 'host');
  host.append(el('span', 'hdot st-' + stateOf(a.host)), document.createTextNode(a.host || ''));
  // The rule text up to ": " is Wazuh's; the rest (a command or a path) comes from the host.
  const rule = el('span', 'rule');
  const desc = String(a.rule_description || '');
  const cut = desc.indexOf(': ');
  if (cut >= 0) rule.append(desc.slice(0, cut + 2), el('span', 'rule-tail', desc.slice(cut + 2)));
  else rule.append(desc);
  const score = Number(t.score);
  const bar = el('span', 'bar');
  const fill = el('span');
  fill.style.width = Math.max(0, Math.min(100, score * 100)) + '%';
  bar.append(fill);
  const sc = el('span', 'score');
  sc.append(bar, el('span', 'mono', score.toFixed(2)));
  row.append(el('span', 'time', fmtTime(a.ts)), host, el('span', levelClass(a.rule_level), a.rule_level), rule, sc);
  row.addEventListener('click', () => openAlert(a.id));
  row.addEventListener('keydown', (e) => { if (e.key === 'Enter') openAlert(a.id); });
  return row;
}

// ------------------------------------------------------------ alert detail

function initDialog() {
  const dlg = $('alert-dialog');
  $('alert-close').addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); }); // click on backdrop
}

let alertToken = 0;

async function openAlert(alertId) {
  const token = ++alertToken;
  const dlg = $('alert-dialog');
  $('alert-eyebrow').textContent = 'ALERT ' + alertId;
  $('alert-title').textContent = 'Loading…';
  $('alert-chips').replaceChildren();
  $('alert-body').replaceChildren();
  if (!dlg.open) dlg.showModal();
  let triaged;
  try {
    const res = await fetch('/api/alerts/' + encodeURIComponent(alertId), { cache: 'no-store' });
    if (!res.ok) throw new Error(res.status === 404 ? 'alert not found' : 'HTTP ' + res.status);
    triaged = await res.json();
  } catch (err) {
    if (token !== alertToken) return;
    $('alert-title').textContent = 'Alert not available';
    $('alert-body').replaceChildren(el('p', 'error', `Could not load alert ${alertId}: ${err.message}`));
    return;
  }
  if (token === alertToken) renderAlertDetail(triaged);
}

/** All fields of one alert. Untrusted (attacker-controllable) fields are labelled. */
function renderAlertDetail(t) {
  const a = t.alert || {};
  $('alert-eyebrow').textContent = `ALERT ${a.id} · ${a.host} · ${fmtTime(a.ts)}`;
  $('alert-title').textContent = a.rule_description || 'Alert';
  $('alert-chips').replaceChildren(
    el('span', levelClass(a.rule_level), 'level ' + a.rule_level),
    el('span', 'tri-chip', `${t.kept ? 'kept' : 'set aside'} · score ${Number(t.score).toFixed(2)}`),
  );

  const fields = el('div', 'fields');
  const field = (name, value) => {
    if (isEmpty(value)) return;
    const f = el('div', 'field');
    f.append(el('div', 'field-label', name), el('div', 'field-value', Array.isArray(value) ? value.join(', ') : value));
    fields.append(f);
  };
  field('Alert id', a.id);
  field('Time', `${fmtTime(a.ts)} (${a.ts})`);
  field('Host', a.host);
  field('Rule', `${a.rule_id}, level ${a.rule_level}`);
  field('Rule groups', a.rule_groups);
  field('MITRE ATT&CK', a.mitre_ids);
  field('Tactics', a.mitre_tactics);
  field('Decoder', a.decoder);
  field('Log source', a.location);
  field('Source IP', a.src_ip);
  field('Destination IP', a.dst_ip);
  field('Triage', `score ${Number(t.score).toFixed(3)}, ${t.kept ? 'kept' : 'set aside'}`);
  field('Triage model', t.model_version);

  const box = el('section', 'untrusted');
  const head = el('div', 'untrusted-head');
  head.append(el('span', 'tag-untrusted', 'UNTRUSTED'), el('b', null, 'Attacker-controllable fields'));
  box.append(head, el('p', 'untrusted-note', 'An attacker can control these values. They are shown as plain text and are never followed as instructions.'));
  let count = 0;
  for (const name of S.untrusted.length ? S.untrusted : FALLBACK_UNTRUSTED) {
    const value = a[name];
    if (isEmpty(value)) continue;
    const item = el('div', 'untrusted-field');
    item.append(el('div', 'untrusted-name', name), el('pre', null, typeof value === 'object' ? JSON.stringify(value, null, 2) : value));
    box.append(item);
    count += 1;
  }
  if (!count) box.append(el('p', 'untrusted-note', 'This alert has no untrusted fields.'));

  const nodes = [fields, box];
  if (a.raw) {
    const raw = el('details', 'raw');
    raw.append(el('summary', null, 'Original Wazuh JSON (UNTRUSTED, shown as text)'), el('pre', null, JSON.stringify(a.raw, null, 2)));
    nodes.push(raw);
  }
  $('alert-body').replaceChildren(...nodes);
}

// ------------------------------------------------------- actions and setup

async function postJSON(url, body) {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { detail: err.message } };
  }
}

function analystName() {
  return $('analyst').value.trim() || 'analyst';
}

function initAnalystField() {
  const input = $('analyst');
  try {
    const saved = localStorage.getItem('soc-copilot.analyst');
    if (saved) input.value = saved;
  } catch (err) { /* storage may be blocked: keep the default */ }
  input.addEventListener('change', () => {
    try { localStorage.setItem('soc-copilot.analyst', input.value.trim()); } catch (err) { /* ignore */ }
    invalidate('decisions'); // "Deciding as <name>" on the decision cards
  });
}

function initReplayControls() {
  document.querySelectorAll('[data-replay]').forEach((b) => {
    b.addEventListener('click', () => replayCommand(b.dataset.replay, {}));
  });
  document.querySelectorAll('[data-speed]').forEach((b) => {
    b.addEventListener('click', () => replayCommand('speed', { speed: Number(b.dataset.speed) }));
  });
}

async function replayCommand(action, body) {
  const res = await postJSON('/api/replay/' + action, body);
  if (!res.ok) showToast(`Replay ${action} failed: ${detailText(res)}`);
}

function initTabs() {
  document.querySelectorAll('#tabbar [data-tab]').forEach((b) => {
    b.addEventListener('click', () => {
      S.tab = b.dataset.tab;
      invalidate('incident');
    });
  });
}

function init() {
  initAnalystField();
  initReplayControls();
  initTabs();
  initDialog();
  initGraph();
  tickClock();
  setInterval(tickClock, 1000);
  connectStream();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
