import { readPcap, sipMessages } from '../engine/pcap.mjs';
import { parseIdentity, checkClaims, checkSignature, importJwk, b64url, unb64url, canonical, tn } from '../engine/passport.mjs';

const get = (u) => fetch(u).then((r) => { if (!r.ok) throw new Error(u); return r.json(); });
const [S, T, M, G] = await Promise.all([get('data/summary.json'), get('data/traces.json'), get('data/mutants.json'), get('data/gate.json')]);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v; else if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
const NS = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v);
  for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
const live = (m) => { document.getElementById('live').textContent = m; };
const region = (label, child) => h('div', { class: 'scrollx', tabindex: '0', role: 'region', 'aria-label': label }, child);
const table = (heads, rows, caption) => h('table', {}, h('caption', { class: 'sr' }, caption), h('thead', {}, h('tr', {}, heads.map((x) => (typeof x === 'string' ? h('th', { scope: 'col' }, x) : h('th', { scope: 'col', class: x.class }, x.t))))), h('tbody', {}, rows));
const verdict = (ok, yes = 'pass', no = 'fail') => h('span', { class: `verdict ${ok ? 'pass' : 'fail'}` }, ok ? yes : no);
const SC = Object.fromEntries(S.scenarios.map((x) => [x.id, x]));
const suitePass = S.scenarios.filter((x) => x.pass).length;
const incCaught = S.incidents.filter((x) => x.caught).length;
const PAIRS = [['white', 'blue'], ['white', 'orange'], ['white', 'green'], ['white', 'brown'], ['white', 'slate'], ['red', 'blue'], ['red', 'orange'], ['red', 'green']];

document.getElementById('lede').textContent = `Eight call failures a carrier edge really sees, each replayed by a planted bug in the Kamailio config and caught by one of ${S.scenarios.length} SIPp calls. The suite runs on a laptop in about three minutes, so a coding agent's change to routing, E911 or STIR/SHAKEN cannot merge unless real calls still behave.`;

// ---------------------------------------------------------------- pcaps -> ladders
const pcapCache = new Map();
async function loadPcap(name) {
  if (!pcapCache.has(name)) pcapCache.set(name, fetch(`files/pcaps/${name}.pcap`).then((r) => r.arrayBuffer()).then((b) => sipMessages(readPcap(new Uint8Array(b)))));
  return pcapCache.get(name);
}
const LANE_ORDER = [5101, 5070, 5060, 5071, 5072, 5081, 5082, 5090];
const kind = (m) => (m.sip.isRequest ? 'k-req' : m.sip.status < 200 ? 'k-prov' : m.sip.status < 300 ? 'k-ok' : 'k-err');
const label = (m) => (m.sip.isRequest ? m.sip.method + (m.sip.method === 'INVITE' ? ` ${tn(m.sip.ruri) || m.sip.ruri.split(':')[1]?.split('@')[0]}` : '') : `${m.sip.status} ${m.sip.reason}`);

const fit = (text, px) => { const n = Math.max(6, Math.floor((px - 12) / 7.4)); return text.length > n ? text.slice(0, n - 3).trimEnd() + '...' : text; };
function ladder(msgs, { evidence = () => false, title }) {
  const lanes = LANE_ORDER.filter((p) => msgs.some((m) => m.sport === p || m.dport === p));
  const LW = 150, GUT = 64, TOP = 52, RH = 30;
  const W = GUT + lanes.length * LW + 10, H = TOP + msgs.length * RH + 12;
  const x = (p) => GUT + lanes.indexOf(p) * LW + LW / 2;
  const t0 = msgs[0]?.t || 0;
  const svg = s('svg', { class: 'ladder', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'group', 'aria-label': `${title}: ${msgs.length} SIP messages. Use the up and down arrow keys to move between messages.` });
  for (const p of lanes) {
    svg.append(s('text', { class: 'lane-name', x: x(p), y: 18, 'text-anchor': 'middle' }, T.lanes[p] || `:${p}`));
    svg.append(s('text', { class: 'lane-port', x: x(p), y: 33, 'text-anchor': 'middle' }, `:${p}`));
    svg.append(s('line', { class: 'lane-line', x1: x(p), x2: x(p), y1: 40, y2: H - 6 }));
  }
  const raw = h('pre', {});
  const head = h('p', { class: 'raw-head' });
  const rawBox = h('div', { class: 'raw', tabindex: '0', role: 'region', 'aria-label': `Selected SIP message, ${title}` }, raw);
  const rows = [];
  const select = (i, focus) => {
    rows.forEach((r, j) => r.classList.toggle('sel', j === i));
    rows.forEach((r, j) => r.setAttribute('aria-pressed', String(j === i)));
    const m = msgs[i];
    head.replaceChildren(h('span', {}, `Message ${i + 1} of ${msgs.length}: :${m.sport} to :${m.dport}, +${Math.round((m.t - t0) * 1000)} ms`), evidence(m) ? h('span', { class: 'verdict fail' }, 'evidence') : '');
    raw.textContent = m.payload.replace(/\r\n/g, '\n').trimEnd();
    if (focus) rows[i].focus();
  };
  msgs.forEach((m, i) => {
    const y = TOP + i * RH;
    const a = x(m.sport), b = x(m.dport), dir = b > a ? 1 : -1;
    const k = kind(m);
    const ev = evidence(m);
    const g = s('g', { class: `row${ev ? ' ev' : ''}`, tabindex: i === 0 ? '0' : '-1', role: 'button', 'aria-pressed': 'false', 'aria-label': `${Math.round((m.t - t0) * 1000)} ms ${fit(label(m), Math.abs(b - a))}, ${T.lanes[m.sport] || m.sport} to ${T.lanes[m.dport] || m.dport}${ev ? ', evidence' : ''}` },
      s('rect', { class: 'hit', x: 2, y: y - 4, width: W - 4, height: RH - 2, rx: 3 }),
      ev ? s('rect', { class: 'band', x: 2, y: y - 4, width: 4, height: RH - 2 }) : null,
      // one text element, so the visible text reads "12 ms INVITE ..." with a space, as the accessible name does
      s('text', {}, s('tspan', { class: 'msg-time', x: 10, y: y + 16 }, `${Math.round((m.t - t0) * 1000)} ms`), ' ', s('tspan', { class: `msg-label ${k}`, x: (a + b) / 2, y: y + 12, 'text-anchor': 'middle' }, fit(label(m), Math.abs(b - a)))),
      s('line', { class: k, x1: a, x2: b - dir * 7, y1: y + 18, y2: y + 18, 'stroke-width': 1.6 }),
      s('path', { class: k, d: `M${b} ${y + 18} l${-dir * 8} -4.5 v9 z` }));
    g.addEventListener('click', () => select(i, false));
    g.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(i, false); }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); const j = Math.max(0, Math.min(msgs.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1))); rows[i].tabIndex = -1; rows[j].tabIndex = 0; select(j, true); }
    });
    rows.push(g);
    svg.append(g);
  });
  const first = msgs.findIndex(evidence);
  if (msgs.length) select(first >= 0 ? first : 0, false);
  return h('div', {}, h('div', { class: 'ladder-wrap', tabindex: '0', role: 'region', 'aria-label': `${title}, ladder diagram` }, svg), head, rawBox);
}

// ---------------------------------------------------------------- tabs
const tabs = [...document.querySelectorAll('[role="tab"]')];
function selectTab(tab, focus = true) {
  for (const t of tabs) { const on = t === tab; t.setAttribute('aria-selected', String(on)); t.tabIndex = on ? 0 : -1; document.getElementById(t.getAttribute('aria-controls')).hidden = !on; }
  if (focus) tab.focus();
  history.replaceState(null, '', '#' + tab.id.slice(2));
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => selectTab(t));
  t.addEventListener('keydown', (e) => { const j = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key]; if (j !== undefined) { e.preventDefault(); selectTab(tabs[j]); } });
});

// ---------------------------------------------------------------- Failed calls
const isInv = (m, port) => m.sip.isRequest && m.sip.method === 'INVITE' && m.dport === port;
const EVIDENCE = {
  'no-failover': (m) => m.dport === 5101 && m.sip.status >= 500,
  'failover-all': (m) => isInv(m, 5072),
  'no-nat-fix': (m) => m.sip.isRequest && m.sip.method === 'BYE' && m.sport === 5090,
  'no-onnet': (m) => isInv(m, 5071),
  'e911-fallthrough': (m) => isInv(m, 5071),
  'legacy-cert': (m) => isInv(m, 5071),
  'no-record-route': (m) => m.dport === 5101 && m.sip.status === 404,
  'always-a': (m) => isInv(m, 5071),
};
function cfgBlock(lines, empty) {
  return lines.length ? h('pre', {}, lines.map((l) => `${String(l.n).padStart(3)}  ${l.text}`).join('\n')) : h('p', { class: 'note' }, empty);
}
async function renderIncident(box, inc, i, mode) {
  const target = inc.tests[0];
  const before = mode === 'before';
  const msgs = await loadPcap(before ? `${inc.id}-before` : target);
  const fails = before ? (S.incidents[i].failures[target] || []) : [];
  const toggle = h('div', { class: 'seg', role: 'group', 'aria-label': 'Which run' },
    h('button', { type: 'button', 'aria-pressed': String(before), onclick: () => renderIncident(box, inc, i, 'before') }, `With ${inc.define}`),
    h('button', { type: 'button', 'aria-pressed': String(!before), onclick: () => renderIncident(box, inc, i, 'after') }, 'After the fix'));
  box.replaceChildren(
    h('h3', {}, inc.title),
    h('dl', { class: 'facts' },
      h('div', {}, h('dt', {}, 'What was reported'), h('dd', {}, inc.symptom)),
      h('div', {}, h('dt', {}, 'What the trace shows'), h('dd', {}, inc.evidence)),
      h('div', {}, h('dt', {}, 'Cause'), h('dd', {}, inc.cause)),
      h('div', {}, h('dt', {}, 'Fix'), h('dd', {}, inc.fix))),
    toggle,
    h('p', {}, before
      ? [verdict(false, '', `${target} fails`), ' ', `Kamailio started with -A ${inc.define}. Caught by: ${inc.caughtBy.join(', ')}.`]
      : [verdict(true, `${target} passes`), ' ', 'Same scenario on the production config.']),
    fails.length ? h('ul', { class: 'fails' }, fails.map((f) => h('li', {}, f))) : null,
    ladder(msgs, { evidence: before ? EVIDENCE[inc.id] : () => false, title: `${target}, ${before ? 'with ' + inc.define : 'after the fix'}` }),
    h('h4', {}, 'The config change'),
    h('div', { class: 'diff' },
      h('div', { class: 'bugside' }, h('h4', {}, `With ${inc.define}`), cfgBlock(inc.bug, 'These lines are missing.')),
      h('div', { class: 'fixside' }, h('h4', {}, 'Production'), cfgBlock(inc.fixLines, 'Nothing extra: the bug lines are gone.'))),
    h('p', { class: 'note' }, 'Line numbers are from ', h('a', { href: 'files/kamailio.cfg' }, 'kamailio.cfg'), '. ', h('a', { href: `files/runbooks/${inc.id}.md` }, 'Runbook'), ' and ', h('a', { href: `files/adr/${inc.adr}.md` }, `ADR-${inc.adr}`), '. Capture: ', h('a', { href: `files/pcaps/${before ? inc.id + '-before' : target}.pcap` }, `${before ? inc.id + '-before' : target}.pcap`), ' (opens in Wireshark or sngrep).'),
  );
}
function renderIncidents() {
  const p = document.getElementById('p-incidents');
  const box = h('div', { class: 'detail' });
  const buttons = S.incidents.map((inc, i) => {
    const [tip, ring] = PAIRS[i];
    const sw = h('span', { class: 'pair', 'aria-hidden': 'true' });
    sw.style.background = `linear-gradient(135deg, var(--p-${tip}) 0 50%, var(--p-${ring}) 50% 100%)`;
    return h('button', { type: 'button', 'aria-pressed': i === 0 ? 'true' : 'false', onclick: (e) => { buttons.forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); renderIncident(box, inc, i, 'before'); live(`Showing ${inc.title}`); } },
      sw, h('span', {}, inc.title, h('span', { class: 'def' }, inc.define)));
  });
  p.replaceChildren(
    h('h2', {}, 'Eight failed calls, each now a failing test'),
    h('p', { class: 'intro' }, `Each one is a fault a carrier edge really has: a missing failover, a NAT'd handset that never gets the BYE, a 911 call on the wrong trunk, a legacy certificate. Each is planted behind a define in the config, so the bad behaviour can be replayed on demand. ${incCaught} of ${S.incidents.length} make their guarding scenario fail; the ladder is read from the capture of that run.`),
    h('div', { class: 'inc' }, h('ul', { class: 'inc-list', 'aria-label': 'Incidents' }, buttons.map((b) => h('li', {}, b))), box));
  renderIncident(box, S.incidents[0], 0, 'before');
}

// ---------------------------------------------------------------- Regression suite
function renderSuite() {
  const p = document.getElementById('p-suite');
  const view = h('div', {});
  const show = async (id) => { const msgs = await loadPcap(id); const a = T.scenarios[id].asserts; view.replaceChildren(h('h3', {}, SC[id].title), a.length ? h('ul', { class: 'fails' }, a.map((x) => h('li', {}, `${x.label}${x.detail ? ` (${x.detail})` : ''}: ${x.pass ? 'pass' : 'fail'}`))) : null, ladder(msgs, { title: id })); live(`Showing ladder for ${id}`); };
  p.replaceChildren(
    h('h2', {}, `${suitePass} of ${S.scenarios.length} calls behave`),
    h('p', { class: 'intro' }, 'Each row is a SIPp caller and one or more SIPp callees (carrier trunks, E911 trunks, the AI receptionist) on both sides of a real Kamailio, with Redis for number lookups and a signer, verifier and CNAM dip beside it. A scenario passes when SIPp sees the responses and headers it expects and the capture shows nothing went where it should not.'),
    region('Scenarios', table(['Scenario', 'What it protects', 'Result', 'Files'], S.scenarios.map((x) => h('tr', {},
      h('td', {}, h('button', { class: 'link', type: 'button', onclick: () => show(x.id) }, x.title), h('div', { class: 'note mono' }, x.id)),
      h('td', {}, x.guards),
      h('td', {}, verdict(x.pass)),
      h('td', {}, h('a', { href: `files/pcaps/${x.id}.pcap` }, 'pcap'), ' ', h('a', { href: `files/scenarios/${x.id}-uac.xml` }, 'caller xml')))), 'Regression scenarios')),
    view);
  show(S.scenarios[0].id);
}

// ---------------------------------------------------------------- Caller trust
const TRUST = [
  { pcap: 'offnet-signed', port: 5071, out: true, title: 'Outbound from our number', sub: 'offnet-signed' },
  { pcap: 'byo-attest-b', port: 5071, out: true, title: "Outbound from a customer's own number", sub: 'byo-attest-b' },
  { pcap: 'legacy-cert-before', port: 5071, out: true, title: 'Outbound, legacy certificate', sub: 'incident legacy-cert' },
  { pcap: 'inbound-verified', port: 5060, from: 5070, out: false, title: 'Inbound, valid signature', sub: 'inbound-verified' },
  { pcap: 'inbound-tampered', port: 5060, from: 5070, out: false, title: 'Inbound, signed for another number', sub: 'inbound-tampered' },
];
async function trustCase(c) {
  const msgs = await loadPcap(c.pcap);
  const inv = msgs.find((m) => m.sip.isRequest && m.sip.method === 'INVITE' && m.dport === c.port && (!c.from || m.sport === c.from));
  const fwd = c.out ? null : msgs.find((m) => m.sip.isRequest && m.sip.method === 'INVITE' && m.dport === 5090);
  return { msgs, inv, identity: inv.sip.get('Identity')[0], fromTn: tn((inv.sip.get('From')[0] || '').match(/sip:([^@;>]+)/)?.[1]), toTn: tn(inv.sip.ruri.match(/sip:([^@;>]+)/)?.[1]), at: inv.t, verstat: fwd ? (fwd.sip.get('P-Asserted-Identity')[0] || '').match(/verstat=([A-Za-z-]+)/)?.[1] : null };
}
async function verifyHere(cs, tamper) {
  let identity = cs.identity, toTn = cs.toTn, now = cs.at;
  if (tamper === 'callee') toTn = '13125550999';
  if (tamper === 'late') now += 61;
  if (tamper === 'attest') {
    const [hd, pl, sg] = identity.split(';')[0].split('.');
    const payload = JSON.parse(new TextDecoder().decode(unb64url(pl)));
    payload.attest = payload.attest === 'A' ? 'B' : 'A';
    identity = `${hd}.${b64url(new TextEncoder().encode(canonical(payload)))}.${sg}` + identity.slice(identity.indexOf(';'));
  }
  const p = parseIdentity(identity);
  const problems = checkClaims(p, { fromTn: cs.fromTn, toTn, now });
  const cert = T.certs[p.header?.x5u];
  const sigOk = cert ? await checkSignature(p, await importJwk(cert.jwk)) : false;
  return { p, problems, cert, sigOk, toTn };
}
function renderTrust() {
  const p = document.getElementById('p-trust');
  const box = h('div', {});
  let current = 0, tamper = null;
  const draw = async () => {
    const c = TRUST[current];
    const cs = await trustCase(c);
    const r = await verifyHere(cs, tamper);
    const own = r.cert?.spc === '742K';
    const items = [
      ['Signature (ES256, checked here with WebCrypto)', r.sigOk],
      ['Claims: orig, dest, iat within 60 s, alg, ppt, info = x5u', r.problems.length === 0],
      ['Certificate chains to the trusted STI-CA (checked in Node)', !!r.cert?.chainOk],
    ];
    if (c.out) items.push([`Signed with our own certificate (SPC 742K); this one is ${r.cert?.spc}`, own]);
    const tb = (id, text) => h('button', { class: 'act', type: 'button', 'aria-pressed': String(tamper === id), onclick: () => { tamper = tamper === id ? null : id; draw(); } }, text);
    box.replaceChildren(
      h('div', { class: 'two' },
        h('div', {},
          h('h3', {}, c.title),
          h('p', { class: 'note' }, `Identity header from the INVITE ${c.out ? 'the edge sent to carrier A' : 'carrier ingress sent to the edge'}, read from ${c.pcap}.pcap. Caller ${cs.fromTn}, callee ${r.toTn}${tamper ? ' (as presented)' : ''}.`),
          h('div', { class: 'raw', tabindex: '0', role: 'region', 'aria-label': 'Decoded PASSporT' }, h('pre', {}, `header  ${canonical(r.p.header)}\npayload ${canonical(r.p.payload)}`)),
          cs.verstat ? h('p', {}, 'The edge passed it to the AI receptionist as ', h('code', {}, `verstat=${cs.verstat}`), '.') : null),
        h('div', {},
          h('h3', {}, 'Verify it in this browser'),
          h('ul', { class: 'checks' }, items.map(([t, ok]) => h('li', {}, verdict(ok, 'pass', 'fail'), h('span', {}, t)))),
          r.problems.length ? h('ul', { class: 'fails' }, r.problems.map((x) => h('li', {}, x))) : null,
          h('h4', {}, 'Try to break it'),
          h('div', { class: 'btnrow' }, tb('callee', 'Present it for another callee'), tb('late', 'Replay it 61 s later'), tb('attest', 'Edit the attestation')))));
    live(`${c.title}: signature ${r.sigOk ? 'verifies' : 'fails'}, ${r.problems.length} claim problems`);
  };
  const cards = TRUST.map((c, i) => h('button', { type: 'button', 'aria-pressed': i === 0 ? 'true' : 'false', onclick: (e) => { cards.forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); current = i; tamper = null; draw(); } }, c.title, h('span', { class: 'sub' }, c.sub)));
  p.replaceChildren(
    h('h2', {}, 'Signed with our certificate, verified on the way in'),
    h('p', { class: 'intro' }, 'Since September 18, 2025, a provider with a STIR/SHAKEN obligation must sign its calls with a certificate obtained with its own SPC token, even when someone else does the signing. Moving traffic off a legacy voice platform is exactly when an old certificate can stay in the signer. Here the edge signs every off-net call with Larkspur\'s certificate (test SPC 742K), picks attestation from number ownership in Redis, and verifies inbound signatures before the AI receptionist sees the call.'),
    h('div', { class: 'cards' }, cards),
    box);
  draw();
}

// ---------------------------------------------------------------- Mutation run
function renderMutants() {
  const p = document.getElementById('p-mutants');
  const n = M.mutants;
  const bar = (lab, v, weak) => { const f = h('div', { class: `fill${weak ? ' weak' : ''}` }); f.style.width = `${(100 * v) / n}%`; return h('div', { class: 'bar' }, h('span', {}, lab), h('div', { class: 'track-wrap' }, h('div', { class: 'track' }, f), h('span', { class: 'val' }, `${v} of ${n}`))); };
  let onlySurv = false;
  const tb = h('tbody', {});
  const fill = () => tb.replaceChildren(...M.list.filter((m) => !m.stillborn && (!onlySurv || !m.caught)).map((m) => h('tr', {},
    h('td', { class: 'num' }, m.line), h('td', {}, h('code', {}, m.text)), h('td', {}, m.caught ? m.by + ((M.workerDependent || []).some((w) => w.line === m.line) ? ' (in this run)' : '') : verdict(false, '', 'survived')), h('td', {}, m.happyCaught ? m.happyBy : 'missed'), h('td', {}, M.notes?.[m.line] || ''))));
  const toggle = h('button', { class: 'act', type: 'button', 'aria-pressed': 'false', onclick: () => { onlySurv = !onlySurv; toggle.setAttribute('aria-pressed', String(onlySurv)); fill(); live(onlySurv ? 'Showing survivors only' : 'Showing every mutant'); } }, 'Only the survivors');
  fill();
  p.replaceChildren(
    h('h2', {}, 'Would the suite stop a bad edit?'),
    h('p', { class: 'intro' }, `The kind of change an agent makes in seconds: one line of routing logic removed. Each of the ${n} statements in the production routing was deleted in turn, and the whole suite was run against real Kamailio again. A mutant is caught when any call misbehaves.`),
    h('div', { class: 'bars', role: 'img', 'aria-label': `Caught: regression suite ${M.caught} of ${n}; two happy-path calls ${M.happyCaught} of ${n}` },
      bar(`Regression suite (${S.scenarios.length} calls)`, M.caught, false), bar('Two happy-path calls', M.happyCaught, true)),
    h('p', { class: 'note' }, `${M.stillborn ? `${M.stillborn} further deletions left a config Kamailio refuses to start, so they are not counted. ` : ''}${M.round1 ? `A first run, against the ${M.round1.scenarios} scenarios the suite had then, caught ${M.round1.caught} of the ${M.round1.mutants} deletions that parsed; the gaps it showed became new scenarios (CANCEL, a NAT'd Via port, pre-loaded Route and Identity headers, a stray BYE, MESSAGE, unknown and verified caller IDs). ` : ''}Every survivor below has a written reason: a gap to close next, or a statement no single call can observe.`),
    h('div', { class: 'btnrow' }, toggle),
    region('Mutants', h('table', {}, h('caption', { class: 'sr' }, 'Every mutant'), h('thead', {}, h('tr', {}, h('th', { scope: 'col', class: 'num' }, 'Line'), h('th', { scope: 'col' }, 'Statement removed'), h('th', { scope: 'col' }, 'Caught by'), h('th', { scope: 'col' }, 'Happy path'), h('th', { scope: 'col' }, 'Note'))), tb)));
}

// ---------------------------------------------------------------- Agent workflow
function renderAgents() {
  const p = document.getElementById('p-agents');
  p.replaceChildren(
    h('h2', {}, 'How the agents work in this repo'),
    h('p', { class: 'intro' }, 'Claude Code, Cursor and Codex all read AGENTS.md. The rules keep agent speed and take away the guesswork: nothing touches routing without a call that fails first, and every number comes from a run.'),
    h('div', { class: 'cols' },
      h('div', {},
        h('h3', {}, 'The loop for any fix'),
        h('ol', { class: 'loop' },
          h('li', {}, 'Reproduce: get the failing call into a capture and read it as a ladder.'),
          h('li', {}, 'Plant the bug behind a ', h('code', {}, '#!ifdef BUG_*'), ' define and add the incident.'),
          h('li', {}, 'Write the guard: a scenario that fails with the define and passes without it.'),
          h('li', {}, 'Fix the production path, outside the define.'),
          h('li', {}, 'Record it: runbook from the incident, ADR when a choice was made.'),
          h('li', {}, 'Run the gate and paste its output into the PR.')),
        h('h3', {}, 'Hard rules'),
        h('ul', {},
          h('li', {}, 'One concern per change; small, reversible diffs.'),
          h('li', {}, 'Never weaken an assertion to pass. A wrong check is changed in its own commit, with the reason.'),
          h('li', {}, 'E911 routing, attestation and certificates always get a human reviewer.'),
          h('li', {}, 'No real SPC tokens, certificates, carrier IPs or customer pcaps in the repo or a prompt.'),
          h('li', {}, 'A falling mutation score needs a new scenario, not a lower threshold.'))),
      h('div', {},
        h('h3', {}, 'The gate, as last run'),
        region('Gate checks', table(['Check', 'Result'], G.checks.map((c) => h('tr', {}, h('td', {}, c.label), h('td', {}, verdict(c.pass)))), 'Gate checks')),
        h('h3', {}, 'Decisions on record'),
        h('ul', {}, S.adrs.map((a) => h('li', {}, h('a', { href: `files/adr/${a.n}.md` }, `ADR-${a.n}`), `: ${a.title}`))),
        h('h3', {}, 'Files'),
        h('ul', { class: 'file-list' }, ['kamailio.cfg', 'dispatcher.list', 'AGENTS.md', 'CLAUDE.md', 'SKILL.md'].map((f) => h('li', {}, h('a', { href: `files/${f}` }, f))), S.incidents.map((i) => h('li', {}, h('a', { href: `files/runbooks/${i.id}.md` }, `runbook: ${i.id}`)))))));
}

// ---------------------------------------------------------------- Measured
function renderMeasured() {
  const p = document.getElementById('p-measured');
  const qa = S.qa;
  p.replaceChildren(
    h('h2', {}, 'Measured, and not measured'),
    h('h3', {}, 'Measured'),
    h('ul', {}, S.measured.map((m) => h('li', {}, m)), qa ? h('li', {}, `Browser: ${qa.checksPassed} of ${qa.checksTotal} checks; axe ${qa.axe}: ${qa.violations} violations in ${qa.views} views.`) : null),
    h('h3', {}, 'Not measured'),
    h('ul', {}, S.notMeasured.map((m) => h('li', {}, m))),
    h('h3', {}, 'Test suites'),
    region('Test suites', table(['Suite', { t: 'Checks', class: 'num' }], S.suites.map((x) => h('tr', {}, h('td', {}, x.suite), h('td', { class: 'num' }, `${x.passed} of ${x.total}`))), 'Test suites')));
}

renderIncidents(); renderSuite(); renderTrust(); renderMutants(); renderAgents(); renderMeasured();
const start = document.getElementById('t-' + (location.hash || '').slice(1));
if (start) selectTab(start, false);
document.documentElement.dataset.ready = '1';
