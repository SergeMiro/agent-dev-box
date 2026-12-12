// Agent Dev Box panel. Every call goes to POST /api/<command>, the same registry as the CLI and MCP.
// The DOM is built with textContent only: finding titles and journal data come from scanned code.
'use strict';

const TOKEN_KEY = 'adbox-token';
(function takeToken() {
  const m = location.hash.match(/token=([0-9a-f]+)/);
  if (m) {
    sessionStorage.setItem(TOKEN_KEY, m[1]);
    history.replaceState(null, '', location.pathname); // keep the token out of the address bar
  }
})();

const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) e.append(k instanceof Node ? k : String(k));
  return e;
}

let selected = null;

async function api(command, args) {
  const token = sessionStorage.getItem(TOKEN_KEY) || '';
  const r = await fetch('/api/' + command, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify(args || {}),
  });
  const body = await r.json().catch(() => ({ ok: false, error: 'bad response ' + r.status }));
  if (r.status === 401) notice('The token is missing or stale. Open the URL that `adbox serve` printed.');
  else if (r.status !== 200) notice(body.error || (body.result && body.result.error) || 'HTTP ' + r.status);
  return { http: r.status, exit: body.exit_code, result: body.result || body };
}

function notice(msg) {
  const n = $('notice');
  n.textContent = msg;
  n.hidden = !msg;
}

function show(label, res) {
  $('output').classList.remove('muted');
  $('output').textContent = `$ adbox ${label}   → exit ${res.exit}\n` + JSON.stringify(res.result, null, 2);
}

async function busy(btn, fn) {
  const all = document.querySelectorAll('button');
  all.forEach((b) => (b.disabled = true));
  const text = btn.textContent;
  btn.textContent = text + '…';
  try { await fn(); } finally {
    btn.textContent = text;
    all.forEach((b) => (b.disabled = false));
  }
}

const VERDICT = {
  pass: ['pass', 'Gate: pass (exit 0)'],
  fail: ['findings', 'Gate: open findings block (exit 1)'],
  human: ['human', 'Gate: a human must decide (exit 3)'],
};

function card(n, label) {
  return el('div', { class: 'card' }, el('div', { class: 'n' }, n), el('div', { class: 'l' }, label));
}

async function loadStatus() {
  const s = await api('status');
  if (s.http !== 200) return;
  if (s.exit === 2) {
    $('verdict').className = 'verdict error';
    $('verdict').textContent = 'Error: ' + (s.result.error || 'run error');
    return;
  }
  const r = s.result;
  $('root').textContent = r.root;
  const g = await api('gate');
  const gr = g.result;
  const [cls, text] = VERDICT[gr.verdict] || ['error', 'Gate: ' + gr.verdict + ' (exit ' + g.exit + ')'];
  $('verdict').className = 'verdict ' + cls;
  $('verdict').textContent = text;
  const sev = r.findings.by_severity || {};
  $('cards').replaceChildren(
    card(r.findings.open, 'open findings'),
    card(gr.blocking.length, 'blocking'),
    card(gr.would_block.length, 'would block (shadow)'),
    card(gr.ask.length, 'need a human'),
    card(gr.waived.length, 'waived'),
    card((sev.critical || 0) + (sev.high || 0), 'critical + high'),
    card(r.protected_approved ? 'signed' : 'unsigned', '.adbox/ config'),
    card(r.findings.fixed, 'fixed'),
  );
  $('notes').replaceChildren(...(gr.notes || []).map((n) => el('li', {}, n)));
  renderApprovals(gr);
}

function renderApprovals(gr) {
  const box = $('approvals');
  const kids = [];
  const p = gr.protected;
  kids.push(el('p', {},
    el('span', { class: 'pill ' + (p.approved ? 'ok' : 'warn') }, p.approved ? 'protected files signed' : 'protected files not signed'),
    ' ', p.reason || '', p.changed && p.changed.length ? ' changed: ' + p.changed.join(', ') : ''));
  if (!p.approved) kids.push(el('pre', {}, 'adbox approve --protected      # in your terminal'));
  if (gr.pending_approvals.length) {
    const rows = gr.pending_approvals.map((r) => el('tr', {},
      el('td', {}, el('code', {}, r.id)), el('td', {}, r.action), el('td', {}, r.target), el('td', {}, r.reason),
      el('td', {}, r.requested_by), el('td', {}, el('code', {}, `adbox approve --request ${r.id}`))));
    kids.push(el('table', {}, el('thead', {}, el('tr', {}, ['Request', 'Action', 'Target', 'Reason', 'By', 'In a terminal'].map((h) => el('th', {}, h)))),
      el('tbody', {}, rows)));
  } else kids.push(el('p', { class: 'muted' }, 'No pending requests.'));
  box.replaceChildren(...kids);
}

async function loadFindings() {
  const f = await api('findings', $('show-all').checked ? { all: true } : {});
  if (f.http !== 200 || f.exit === 2) return;
  const list = f.result.findings || [];
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  list.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  $('findings-empty').hidden = list.length > 0;
  $('findings').querySelector('tbody').replaceChildren(...list.map((x) => el('tr', {
    class: 'click' + (selected === x.id ? ' sel' : ''), 'data-id': x.id, on: { click: () => openDetail(x.id) },
  },
  el('td', {}, el('span', { class: 'sev ' + x.severity }, x.severity)),
  el('td', {}, x.module), el('td', {}, x.rule), el('td', {}, x.title),
  el('td', {}, el('span', { class: 'pill ' + (x.decision === 'block' ? 'bad' : x.decision === 'ask' ? 'warn' : '') }, x.decision)),
  el('td', {}, x.status))));
}

function dl(pairs) {
  return el('dl', {}, pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

async function openDetail(id) {
  selected = id;
  const r = await api('explain', { id });
  if (r.http !== 200 || r.exit === 2) return;
  const x = r.result;
  const f = x.finding;
  $('detail').hidden = false;
  $('detail-title').textContent = `${f.title}`;
  const loc = f.location ? f.location.path + (f.location.line ? ':' + f.location.line : '') : '';
  const parts = [dl([
    ['id', el('code', {}, f.id)], ['module / rule', `${f.module} / ${f.rule}`], ['severity', f.severity],
    ['status', f.status], ['policy', `${x.decision} (mode ${x.policy.mode}, min ${x.policy.min_severity})`],
    ['location', loc], ['message', f.message], ['fix attempts', String(x.attempts)],
    ['waiver', x.waiver ? `${x.waiver.reason} (until ${x.waiver.expires})` : ''],
    ['verify with', el('code', {}, f.verify)], ['first / last seen', `${f.first_seen} / ${f.last_seen}`],
  ])];
  if (x.plan) parts.push(el('h3', {}, 'Fix plan'), dl([['summary', x.plan.summary], ['risk', x.plan.risk], ['files', x.plan.files.join(', ')]]),
    x.plan.human_steps.length ? el('p', {}, 'Human steps: ' + x.plan.human_steps.join('; ')) : null);
  if (x.prevention) parts.push(el('h3', {}, 'Prevention'), el('p', {}, `${x.prevention.kind}: ${x.prevention.summary}`),
    x.prevention.content ? el('pre', {}, x.prevention.content) : null);
  parts.push(el('h3', {}, 'Evidence'), ...f.evidence.map((e) => el('p', {}, el('span', { class: 'muted' }, `${e.at} ${e.kind}: `), e.summary)));
  $('detail-body').replaceChildren(...parts);
  document.querySelectorAll('#findings tbody tr').forEach((tr) => tr.classList.toggle('sel', tr.dataset.id === id));
  $('detail').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function loadJournal() {
  const [j, v] = [await api('audit', { tail: 30 }), await api('audit', { verify: true })];
  if (j.http !== 200 || j.exit === 2) return;
  const chain = $('chain');
  chain.className = 'pill ' + (v.result.ok ? 'ok' : 'bad');
  chain.textContent = v.result.ok ? `hash chain intact, ${v.result.entries} entries` : `chain broken at #${v.result.broken_at}: ${v.result.reason}`;
  $('journal').querySelector('tbody').replaceChildren(...(j.result.entries || []).slice().reverse().map((e) => el('tr', {},
    el('td', {}, e.seq), el('td', {}, e.ts.replace('T', ' ').slice(0, 19)), el('td', {}, e.actor), el('td', {}, e.event),
    el('td', { class: 'data' }, JSON.stringify(e.data)))));
}

async function loadModules() {
  const m = await api('modules');
  if (m.http !== 200 || m.exit === 2) return;
  $('modules').replaceChildren(...m.result.modules.map(({ enabled, manifest: x }) => el('div', { class: 'card' },
    el('div', {}, el('b', {}, x.id), ' ', el('span', { class: 'pill ' + (enabled ? 'ok' : '') }, enabled ? 'enabled' : 'off')),
    el('div', { class: 'l' }, x.summary), el('div', { class: 'l' }, 'rules: ' + x.rules.join(', ')),
    el('div', { class: 'actions' }, el('button', {
      class: 'ghost', 'data-module': x.id,
      on: { click: (ev) => toggleModule(ev.target, x.id, !enabled) },
    }, enabled ? 'Disable' : 'Enable')))));
}

async function toggleModule(btn, id, on) {
  const verb = on ? 'enable' : 'disable';
  if (!confirm(`${verb} ${id}? This edits .adbox/config.toml; the gate answers 3 until a human runs \`adbox approve --protected\`.`)) return;
  await busy(btn, async () => {
    show(`module --${verb} ${id}`, await api('module', { [verb]: [id] }));
    await loadModules();
    await refresh();
  });
}

async function refresh() {
  notice('');
  await loadStatus();
  await loadFindings();
  if (selected) await openDetail(selected).catch(() => {});
  await loadJournal();
}

function wire() {
  $('btn-refresh').addEventListener('click', (ev) => busy(ev.target, refresh));
  $('btn-scan').addEventListener('click', (ev) => busy(ev.target, async () => { show('scan', await api('scan')); await refresh(); }));
  $('btn-verify-all').addEventListener('click', (ev) => busy(ev.target, async () => { show('verify --all', await api('verify', { all: true })); await refresh(); }));
  $('btn-verify').addEventListener('click', (ev) => busy(ev.target, async () => { show('verify --id ' + selected, await api('verify', { id: selected })); await refresh(); }));
  $('btn-plan').addEventListener('click', (ev) => busy(ev.target, async () => show('fix --dry-run --id ' + selected, await api('fix', { id: selected, dry_run: true }))));
  $('btn-fix').addEventListener('click', (ev) => {
    if (!confirm('Run the fix loop for ' + selected + '? It creates a branch, changes files, runs the tests and commits there. main is not touched.')) return;
    busy(ev.target, async () => { show('fix --id ' + selected, await api('fix', { id: selected })); await refresh(); });
  });
  $('btn-close').addEventListener('click', () => { selected = null; $('detail').hidden = true; loadFindings(); });
  $('show-all').addEventListener('change', loadFindings);
}

document.addEventListener('DOMContentLoaded', () => {
  wire();
  if (!sessionStorage.getItem(TOKEN_KEY)) notice('No token. Open the URL that `adbox serve` printed (it ends with #token=...).');
  refresh();
  loadModules();
});
