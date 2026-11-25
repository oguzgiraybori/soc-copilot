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
  selected: null,         // selected incident id
  userPicked: false,      // the analyst clicked an incident tab: stop auto-selecting
  reasons: {},            // proposal id -> reject reason being typed
  replayTime: null,       // replay clock: time of the last replayed alert
};

const MAX_ALERTS = 2000;  // same limit as the server's DashboardState
const MAX_ROWS = 150;     // rows shown per alert column
const SEVERITY = { clean: 0, suspicious: 1, compromised: 2 };
const FALLBACK_UNTRUSTED = ['full_log', 'user', 'command', 'file_path', 'url', 'user_agent', 'extra'];

// Fixed node positions (a compact 2x2 grid), so hosts never jump around on the projector.
// Tight spacing on purpose: the graph is scaled to fit its panel, so less empty space between
// the nodes means bigger nodes and text on a 1280x720 projector (R7.4).
const POSITIONS = {
  'web-01': { x: 150, y: 80 },
  'db-01': { x: 520, y: 80 },
  'ws-01': { x: 150, y: 245 },
  'sink-01': { x: 520, y: 245 },
};

// Host-state colours: same values as style.css (colour-blind safe, plus text + border cues).
const COLORS = {
  clean: { fill: '#37474f', line: '#81c784', text: '#ffffff', border: 'solid', width: 3 },
  suspicious: { fill: '#e69f00', line: '#ffe08a', text: '#000000', border: 'solid', width: 5 },
  compromised: { fill: '#c62828', line: '#ff8a80', text: '#ffffff', border: 'double', width: 9 },
  isolated: { fill: '#0b4f8a', line: '#56b4e9', text: '#ffffff', border: 'dashed', width: 6 },
};

const STATUS_TEXT = {
  pending: 'waiting for the analyst',
  approved: 'approved',
  executed: 'executed: host isolated',
  failed: 'execution failed',
  refused: 'refused',
  rejected: 'rejected',
  reverted: 'reverted: host reconnected',
};

const AUDIT_TEXT = {
  proposal_created: 'proposed',
  proposal_refused: 'refused',
  approved: 'approved',
  rejected: 'rejected',
  executed: 'executed',
  execution_failed: 'failed',
  reverted: 'reconnected',
};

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

let toastTimer = null;
function showToast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 6000);
}

function setConnection(kind, text) {
  const c = $('conn');
  c.className = 'conn conn-' + kind;
  c.textContent = text;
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
  if (parts.has('incident')) { renderIncidentTabs(); renderIncident(); }
  if (parts.has('proposals')) renderProposals();
  if (parts.has('audit')) renderAudit();
  if (parts.has('alerts')) renderAlerts();
}

// ------------------------------------------------- stream + snapshot loading

let source = null;

function connectStream() {
  setConnection('wait', 'connecting');
  source = new EventSource('/api/stream');
  // (Re)connected: reload the snapshot, then follow the stream.
  source.onopen = () => {
    setConnection('ok', 'live stream');
    loadState();
  };
  source.onmessage = (msg) => {
    let ev;
    try { ev = JSON.parse(msg.data); } catch (err) { return; }
    onStreamEvent(ev);
  };
  source.onerror = () => {
    S.ready = false; // buffer until the snapshot is reloaded after reconnecting
    setConnection('lost', 'reconnecting');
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
  for (const inc of Object.values(S.incidents)) (inc.hosts || []).forEach((h) => addHost(h));
  if (S.alerts.length && S.alerts[S.alerts.length - 1].alert) {
    S.replayTime = S.alerts[S.alerts.length - 1].alert.ts;
  }
  document.body.classList.toggle('replay', S.mode === 'replay');
  autoSelectIncident();
  invalidate('top', 'graph', 'incident', 'proposals', 'audit', 'alerts');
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
    case 'audit': S.audit.push(d); invalidate('audit'); break;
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

function addAlert(t) {
  const id = t.alert && t.alert.id;
  if (!id || S.alertIds.has(id)) return; // malformed or duplicate (same rule as the server)
  S.counters.received += 1;
  if (t.kept) S.counters.kept += 1; else S.counters.set_aside += 1;
  S.alerts.push(t);
  S.alertIds.add(id);
  while (S.alerts.length > MAX_ALERTS) S.alertIds.delete(S.alerts.shift().alert.id);
  S.replayTime = t.alert.ts;
  invalidate('top', 'alerts');
}

function setIncident(inc) {
  const old = S.incidents[inc.id];
  if (old && old.version > inc.version) return; // an older version arrived late
  S.incidents[inc.id] = inc;
  (inc.hosts || []).forEach((h) => addHost(h));
  autoSelectIncident();
  // Proposals too: their citation chips are numbered by the incident's current event order,
  // so they must be redrawn with it or the same "A19" would name different alerts.
  invalidate('graph', 'incident', 'proposals');
}

function setAnalysis(an) {
  const old = S.analyses[an.incident_id];
  if (old && old.incident_version > an.incident_version) return;
  S.analyses[an.incident_id] = an;
  invalidate('incident');
}

function setProposal(p) {
  S.proposals[p.id] = p;
  autoSelectIncident();
  invalidate('proposals');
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

/** What the graph shows: isolation by the approval gate overrides the colour (R8). */
function hostState(host) {
  return S.isolated.has(host) ? 'isolated' : baseState(host);
}

function isEntryHost(host) {
  return Object.values(S.incidents).some((inc) => inc.entry_host === host);
}

// ------------------------------------------------------ attack graph (R7.1)

let cy = null;

function graphStyle() {
  const style = [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: 260,
        height: 124,
        label: 'data(label)',
        'text-wrap': 'wrap',
        'text-max-width': 250,
        'text-valign': 'center',
        'text-halign': 'center',
        'font-size': 26,
        'font-weight': 'bold',
      },
    },
    {
      selector: 'edge',
      style: {
        width: 5,
        'curve-style': 'bezier',
        'line-color': '#e2e8f0',
        'target-arrow-color': '#e2e8f0',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 1.6,
        label: 'data(label)',
        'font-size': 20,
        color: '#ffffff',
        'text-background-color': '#0b0f14',
        'text-background-opacity': 0.9,
        'text-background-padding': 4,
      },
    },
  ];
  for (const [state, c] of Object.entries(COLORS)) {
    style.push({
      selector: 'node.' + state,
      style: {
        'background-color': c.fill,
        'border-color': c.line,
        'border-style': c.border,
        'border-width': c.width,
        color: c.text,
      },
    });
  }
  return style;
}

function initGraph() {
  if (!window.cytoscape) {
    $('graph').append(el('p', 'error', 'Graph library missing (static/vendor/cytoscape.min.js).'));
    return;
  }
  cy = window.cytoscape({
    container: $('graph'),
    style: graphStyle(),
    layout: { name: 'preset' },
    userZoomingEnabled: false,
    userPanningEnabled: false,
    boxSelectionEnabled: false,
    autoungrabify: true,
    minZoom: 0.3,
    maxZoom: 1.4,
  });
  // Re-fit whenever the panel changes size (window resize, legend or panels rendered later),
  // so the whole 2x2 grid is always visible and as large as the panel allows.
  const refit = () => { cy.resize(); cy.fit(undefined, 12); };
  window.addEventListener('resize', refit);
  if (window.ResizeObserver) new ResizeObserver(refit).observe($('graph'));
}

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

function nodePosition(name) {
  if (POSITIONS[name]) return POSITIONS[name];
  const extra = S.hostOrder.filter((n) => !POSITIONS[n]);
  const i = extra.indexOf(name);
  return { x: 150 + 370 * (i % 2), y: 570 + 240 * Math.floor(i / 2) }; // more rows below the grid
}

function renderGraph() {
  if (!cy) return;
  const edges = collectEdges();
  edges.forEach((e) => { addHost(e.src); addHost(e.dst); });
  cy.batch(() => {
    for (const name of S.hostOrder) {
      const host = S.hosts[name];
      const state = hostState(name);
      let node = cy.getElementById(name);
      if (node.empty()) {
        const pos = nodePosition(name);
        node = cy.add({ group: 'nodes', data: { id: name }, position: { x: pos.x, y: pos.y } });
      }
      const entry = isEntryHost(name) ? '  (entry)' : '';
      node.data('label', name + entry + '\n' + (host.role || host.ip || '') + '\n' + state.toUpperCase());
      node.classes(state);
    }
    for (const e of edges) {
      const id = e.src + '->' + e.dst;
      let edge = cy.getElementById(id);
      if (edge.empty()) edge = cy.add({ group: 'edges', data: { id, source: e.src, target: e.dst } });
      edge.data('label', fmtTime(e.first_ts)); // the legend says "first seen"
    }
  });
  cy.fit(undefined, 12);
}

// ------------------------------------------------------------------ top bar

function renderTopBar() {
  $('title').textContent = S.title;
  document.title = S.title;
  const badge = $('mode-badge');
  badge.textContent = S.mode === 'replay' ? 'REPLAY' : 'LIVE';
  badge.className = 'badge mode-' + (S.mode === 'replay' ? 'replay' : 'live');

  $('count-received').textContent = S.counters.received;
  $('count-kept').textContent = S.counters.kept;
  $('count-aside').textContent = S.counters.set_aside;

  const total = Number(S.spend.total_usd || 0);
  const cap = Number(S.spend.cap_usd || 0);
  const calls = Number(S.spend.calls || 0);
  const spend = $('spend');
  spend.textContent = cap
    ? `LLM $${total.toFixed(2)} / $${cap.toFixed(2)} · ${calls} calls`
    : `LLM $${total.toFixed(2)} · ${calls} calls`;
  spend.classList.toggle('warn', cap > 0 && total >= 0.8 * cap);

  $('replay-controls').hidden = S.mode !== 'replay';
  document.querySelectorAll('[data-replay]').forEach((b) => {
    const playing = S.status.replay_playing;
    b.classList.toggle('active', (b.dataset.replay === 'play') === Boolean(playing) && playing !== undefined);
  });
  document.querySelectorAll('[data-speed]').forEach((b) => {
    b.classList.toggle('active', Number(b.dataset.speed) === Number(S.status.replay_speed));
  });
  $('status-msg').textContent = S.status.message || '';
}

function tickClock() {
  $('clock').textContent = S.mode === 'replay'
    ? 'replay ' + fmtTime(S.replayTime)
    : fmtTime(new Date().toISOString());
}

// ---------------------------------------------------- incident view (R7.3)

function selectIncident(id, byUser) {
  if (byUser) S.userPicked = true;
  if (S.selected !== id) {
    S.selected = id;
    invalidate('incident', 'proposals');
  }
}

/** Show the incident with the newest open question, else the most recently updated one. */
function autoSelectIncident() {
  if (S.userPicked && S.incidents[S.selected]) return;
  const pending = Object.values(S.proposals).filter((p) => p.status === 'pending').sort(byTime('created_at'));
  if (pending.length) {
    selectIncident(pending[pending.length - 1].incident_id, false);
    return;
  }
  const list = Object.values(S.incidents).sort(byTime('updated_at'));
  if (list.length) selectIncident(list[list.length - 1].id, false);
}

function renderIncidentTabs() {
  const nav = $('incident-tabs');
  nav.replaceChildren();
  const list = Object.values(S.incidents).sort(byTime('opened_at'));
  if (!list.length) {
    nav.append(el('p', 'muted', 'No incidents yet. Benign activity is being set aside.'));
    return;
  }
  for (const inc of list) {
    const label = `${inc.id} · ${(inc.hosts || []).length} host(s) · ${inc.status}`;
    const tab = el('button', 'tab' + (inc.id === S.selected ? ' active' : ''), label);
    tab.type = 'button';
    tab.addEventListener('click', () => selectIncident(inc.id, true));
    nav.append(tab);
  }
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
  const box = $('incident');
  box.replaceChildren();
  const inc = S.incidents[S.selected];
  const an = inc ? S.analyses[inc.id] : null;
  renderInjectionBanner(an);
  if (!inc) return;

  const head = el('div', 'incident-head');
  head.append(el('h2', null, inc.id), el('span', 'badge', inc.status));
  head.append(el('span', 'muted', `version ${inc.version} · entry ${inc.entry_host} · ${(inc.events || []).length} alerts`));
  box.append(head);
  const rules = ruleNames(inc.rule_trace);
  if (rules.length) box.append(el('div', 'muted engine', 'Correlation rules: ' + rules.join(', ')));

  if (!an) {
    box.append(el('p', 'muted', 'Waiting for the Copilot analysis...'));
    return;
  }
  let engine = `Analysis by ${an.engine} of version ${an.incident_version}`;
  if (an.incident_version < inc.version) engine += ' (the incident has grown since; a new analysis follows)';
  box.append(el('div', 'muted engine', engine));
  box.append(renderNarrative(an, inc));
  if (an.report) box.append(renderReport(an.report, inc));
  if ((an.dropped_claims || []).length) box.append(renderDropped(an.dropped_claims, inc));
}

/** Warning when the verifier found instruction-like text in untrusted fields (R9). */
function renderInjectionBanner(an) {
  const banner = $('injection-banner');
  banner.replaceChildren();
  const flags = (an && an.injection_flags) || [];
  banner.hidden = flags.length === 0;
  if (!flags.length) return;
  banner.append(el('strong', null, `Possible prompt injection in attacker-controlled alert fields (${flags.length})`));
  banner.append(el('div', null, 'The Copilot treats this text as data, never as instructions (R9).'));
  for (const f of flags.slice(0, 5)) banner.append(el('pre', null, f));
}

function renderNarrative(an, inc) {
  const sec = el('section', 'narrative');
  sec.append(el('h3', null, 'Attack chain'));
  const steps = (an.narrative || []).slice().sort((a, b) => a.step - b.step);
  if (!steps.length) sec.append(el('p', 'muted', 'No narrative steps.'));
  const ol = el('ol', 'steps');
  for (const step of steps) {
    const li = el('li', 'step');
    const meta = el('div', 'step-meta');
    meta.append(el('span', 'step-no', 'Step ' + step.step));
    if (step.tactic) meta.append(el('span', 'tactic', step.tactic));
    if (step.host) meta.append(el('span', null, step.host));
    li.append(meta, claimBody(step, inc));
    ol.append(li);
  }
  sec.append(ol);
  return sec;
}

function renderReport(rep, inc) {
  const sec = el('section', 'report');
  const h = el('h3', null, 'Report: ' + rep.title + ' ');
  h.append(el('span', 'badge sev-' + rep.severity, String(rep.severity).toUpperCase()));
  sec.append(h);
  for (const s of rep.sections || []) {
    sec.append(el('h4', null, s.title));
    for (const c of s.claims || []) sec.append(claimBody(c, inc));
  }
  if ((rep.recommendations || []).length) {
    sec.append(el('h4', null, 'Recommendations'));
    for (const c of rep.recommendations) sec.append(claimBody(c, inc));
  }
  return sec;
}

/** Claims that failed verification (R6.2): shown greyed with their problems. */
function renderDropped(claims, inc) {
  const sec = el('section', 'dropped');
  sec.append(el('h4', null, 'Dropped claims (failed verification)'));
  for (const c of claims) {
    const body = claimBody(c, inc);
    body.classList.add('flagged');
    sec.append(body);
  }
  return sec;
}

/** One claim: its text, a chip per cited alert, technique ids, and any problems. */
function claimBody(claim, inc) {
  const problems = claim.problems || [];
  const div = el('div', 'claim' + (problems.length ? ' flagged' : ''));
  div.append(el('span', 'claim-text', claim.text));
  for (const id of claim.alert_ids || []) div.append(chip(id, inc));
  for (const t of claim.technique_ids || []) div.append(el('span', 'technique', t));
  if (!claim.verified && !problems.length) div.append(el('span', 'muted', ' (not verified)'));
  if (problems.length) div.append(el('div', 'problems', 'Flagged: ' + problems.join('; ')));
  return div;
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

// ------------------------------------------- containment proposals (R8)

// What the proposals panel showed last time (see renderProposals).
let proposalsShown = '';

function renderProposals() {
  const box = $('proposals');
  // Open questions first, then isolated hosts (they carry the Reconnect button), then the newest.
  const rank = (p) => ({ pending: 0, executed: 1 })[p.status] ?? 2;
  const all = Object.values(S.proposals).sort((a, b) => rank(a) - rank(b) || ms(b.created_at) - ms(a.created_at));
  const inc = S.incidents[S.selected];
  // Redraw only when something visible changed. During an attack the incident changes every
  // second; replacing the cards each time would swap the Approve button under the analyst's
  // mouse and swallow the click (found in the live containment test, 23 Nov).
  const shown = JSON.stringify([S.selected, all.map((p) => [p.id, p.status, p.incident_id, p.decided_by,
    p.decided_at, p.result, p.rationale, (p.alert_ids || []).map((id) => chip(id, inc).textContent)])]);
  if (shown === proposalsShown) return;
  proposalsShown = shown;
  box.replaceChildren();
  // Open questions and isolated hosts in other incidents: offer to jump there. An incident that
  // merged into another one closes, and its isolated host's Reconnect button would otherwise be
  // out of sight (demo rehearsal, 25 Nov).
  for (const p of all) {
    if (p.incident_id === S.selected || !['pending', 'executed'].includes(p.status)) continue;
    const text = p.status === 'pending'
      ? `Waiting for you: isolate ${p.target}? (${p.incident_id}) `
      : `${p.target} is isolated (${p.incident_id}); Reconnect is there. `;
    const n = el('div', 'notice', text);
    const show = el('button', 'btn small', 'Show');
    show.type = 'button';
    show.addEventListener('click', () => selectIncident(p.incident_id, true));
    n.append(show);
    box.append(n);
  }
  for (const p of all) {
    if (p.incident_id === S.selected) box.append(proposalCard(p, inc));
  }
}

function proposalCard(p, inc) {
  const card = el('div', 'proposal-card status-' + p.status);
  card.append(el('h3', null, p.status === 'pending'
    ? `Isolate ${p.target} from the network?`
    : `Isolate ${p.target} from the network`));
  const meta = el('div', 'step-meta');
  meta.append(el('span', 'badge st-' + p.status, STATUS_TEXT[p.status] || p.status));
  meta.append(el('span', null, `${p.id} · proposed ${fmtTime(p.created_at)}`));
  card.append(meta);
  card.append(el('p', 'rationale', p.rationale));
  if ((p.alert_ids || []).length) {
    const cites = el('div', 'cites');
    cites.append(el('span', 'muted', 'Evidence:'));
    p.alert_ids.forEach((id) => cites.append(chip(id, inc)));
    card.append(cites);
  }
  if (p.decided_by) card.append(el('p', 'result', `Decided by ${p.decided_by} at ${fmtTime(p.decided_at)}`));
  if (p.result) card.append(el('p', 'result', p.result));

  const actions = el('div', 'actions');
  if (p.status === 'pending') {
    const approve = el('button', 'btn approve', 'Approve');
    const reject = el('button', 'btn reject', 'Reject');
    const reason = el('input');
    reason.type = 'text';
    reason.maxLength = 500;
    reason.placeholder = 'Reason (optional)';
    reason.value = S.reasons[p.id] || '';
    reason.addEventListener('input', () => { S.reasons[p.id] = reason.value; });
    approve.type = 'button';
    reject.type = 'button';
    approve.addEventListener('click', () => decide(p.id, 'approve', '', [approve, reject]));
    reject.addEventListener('click', () => decide(p.id, 'reject', reason.value, [approve, reject]));
    actions.append(approve, reject, reason);
  } else if (p.status === 'executed') {
    const reconnect = el('button', 'btn reconnect', 'Reconnect ' + p.target);
    reconnect.type = 'button';
    reconnect.addEventListener('click', () => decide(p.id, 'revert', '', [reconnect]));
    actions.append(reconnect);
  }
  if (actions.childElementCount) card.append(actions);
  return card;
}

/** Send the analyst's decision. Only the server's approval gate can execute anything. */
async function decide(proposalId, action, reason, buttons) {
  buttons.forEach((b) => { b.disabled = true; });
  const url = '/api/proposals/' + encodeURIComponent(proposalId) + '/' + action;
  const res = await postJSON(url, { analyst: analystName(), reason: reason || '' });
  if (res.ok) {
    setProposal(res.data); // the same update also arrives over the stream
  } else {
    showToast(`Could not ${action} ${proposalId}: ${detailText(res)}`);
    buttons.forEach((b) => { b.disabled = false; });
  }
}

// ---------------------------------------------------------- audit log (R8.4)

function renderAudit() {
  const ol = $('audit');
  ol.replaceChildren();
  if (!S.audit.length) {
    ol.append(el('li', 'muted', 'No proposals or decisions yet.'));
    return;
  }
  for (const a of S.audit.slice(-100).reverse()) { // newest first
    const li = el('li', 'audit-' + a.kind);
    li.append(
      el('span', 'time', fmtTime(a.ts)),
      el('span', 'kind', AUDIT_TEXT[a.kind] || a.kind),
      el('span', null, a.proposal_id + ' · ' + a.target),
      el('span', 'muted', a.actor),
    );
    if (a.detail) li.append(el('span', 'detail', a.detail));
    ol.append(li);
  }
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
  fillAlertRows($('kept-rows'), kept);
  fillAlertRows($('aside-rows'), aside);
  $('kept-n').textContent = S.counters.kept;
  $('aside-n').textContent = S.counters.set_aside;
}

function fillAlertRows(tbody, list) {
  tbody.replaceChildren();
  for (const t of list) {
    const a = t.alert || {};
    const tr = el('tr', a.rule_level >= 10 ? 'lvl-high' : '');
    tr.append(
      el('td', 'time', fmtTime(a.ts)),
      el('td', 'host', a.host),
      el('td', 'num level', a.rule_level),
      el('td', null, a.rule_description),
      el('td', 'num', Number(t.score).toFixed(2)),
    );
    tr.tabIndex = 0;
    tr.title = 'Show alert ' + a.id;
    tr.addEventListener('click', () => openAlert(a.id));
    tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') openAlert(a.id); });
    tbody.append(tr);
  }
}

// ------------------------------------------------------------ alert detail

function initDialog() {
  const dlg = $('alert-dialog');
  $('alert-close').addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); }); // click on backdrop
}

async function openAlert(alertId) {
  const dlg = $('alert-dialog');
  const body = $('alert-body');
  body.replaceChildren(el('p', 'muted', 'Loading alert ' + alertId + '...'));
  if (!dlg.open) dlg.showModal();
  let triaged;
  try {
    const res = await fetch('/api/alerts/' + encodeURIComponent(alertId), { cache: 'no-store' });
    if (!res.ok) throw new Error(res.status === 404 ? 'alert not found' : 'HTTP ' + res.status);
    triaged = await res.json();
  } catch (err) {
    body.replaceChildren(el('p', 'error', `Could not load alert ${alertId}: ${err.message}`));
    return;
  }
  renderAlertDetail(body, triaged);
}

/** All fields of one alert. Untrusted (attacker-controllable) fields are labelled. */
function renderAlertDetail(body, t) {
  const a = t.alert || {};
  body.replaceChildren();
  body.append(el('h2', null, a.rule_description || 'Alert'));

  const table = el('table', 'fields');
  const row = (name, value) => {
    if (isEmpty(value)) return;
    const tr = el('tr');
    tr.append(el('th', null, name), el('td', null, Array.isArray(value) ? value.join(', ') : value));
    table.append(tr);
  };
  row('Alert id', a.id);
  row('Time', `${fmtTime(a.ts)} (${a.ts})`);
  row('Host', a.host);
  row('Rule', `${a.rule_id}, level ${a.rule_level}`);
  row('Rule groups', a.rule_groups);
  row('MITRE ATT&CK', a.mitre_ids);
  row('Tactics', a.mitre_tactics);
  row('Decoder', a.decoder);
  row('Log source', a.location);
  row('Source IP', a.src_ip);
  row('Destination IP', a.dst_ip);
  row('Triage', `score ${Number(t.score).toFixed(3)}, ${t.kept ? 'kept' : 'set aside'}`);
  row('Triage model', t.model_version);
  body.append(table);

  const box = el('section', 'untrusted');
  box.append(el('h3', null, 'Untrusted fields'));
  box.append(el('p', 'muted', 'An attacker can control these values. They are shown as plain text and are never followed as instructions.'));
  let shown = 0;
  for (const field of S.untrusted.length ? S.untrusted : FALLBACK_UNTRUSTED) {
    const value = a[field];
    if (isEmpty(value)) continue;
    const item = el('div', 'untrusted-field');
    const label = el('div', 'untrusted-label');
    label.append(el('span', 'tag-untrusted', 'UNTRUSTED'), el('span', null, field));
    item.append(label, el('pre', null, typeof value === 'object' ? JSON.stringify(value, null, 2) : value));
    box.append(item);
    shown += 1;
  }
  if (!shown) box.append(el('p', 'muted', 'This alert has no untrusted fields.'));
  body.append(box);

  if (a.raw) {
    const raw = el('details', 'raw');
    raw.append(el('summary', null, 'Original Wazuh JSON (UNTRUSTED, shown as text)'));
    raw.append(el('pre', null, JSON.stringify(a.raw, null, 2)));
    body.append(raw);
  }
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

function init() {
  initAnalystField();
  initReplayControls();
  initDialog();
  initGraph();
  tickClock();
  setInterval(tickClock, 1000);
  connectStream();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
