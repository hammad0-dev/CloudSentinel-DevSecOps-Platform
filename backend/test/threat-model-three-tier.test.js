'use strict';
// Threat model of a three-tier repository (frontend/ nginx Dockerfile with static files and no package.json, backend/
// Express + pg): the frontend component comes from eksWorkload's detection (the same one the EKS generator and the
// pipeline use), is the public entry point, and brings its own threats. Before this change the static frontend was
// detected and then dropped, so a three-tier project got exactly the threats of the two-tier project.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const eks = require('../services/eksWorkload');
const tm = require('../services/threatModel');
const { buildArchitecture, READ_BOUNDS } = require('../services/threatModel/architecture');

const FIX = path.resolve(__dirname, '../../test-fixtures');
const THREE = path.join(FIX, 'cloudsentinel-test-three-tier-docker');

function copy(src, dst) { fs.cpSync(src, dst, { recursive: true }); return dst; }
function tmp(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix)); }
// Two-tier: the same backend and RDS, without a frontend folder.
function twoTier() { const d = tmp('tm-two-'); copy(path.join(THREE, 'backend'), path.join(d, 'backend')); return d; }
// Three-tier with a changed file under the frontend folder.
function threeTier(edit = {}) {
  const d = copy(THREE, tmp('tm-three-'));
  for (const [file, text] of Object.entries(edit)) { fs.mkdirSync(path.dirname(path.join(d, file)), { recursive: true }); fs.writeFileSync(path.join(d, file), text); }
  return d;
}
const rm = d => fs.rmSync(d, { recursive: true, force: true });
const build = async dir => { try { return await tm.buildThreatModel(dir, {}); } finally { /* caller removes */ } };
const keys = r => new Set(r.threats.map(t => `${t.ruleId} @ ${t.componentName}`));
const byRule = (r, id) => r.threats.filter(t => t.ruleId === id);

// ---- detection: one implementation (eksWorkload), no copy in the threat model ---------------------------------------
test('the frontend component comes from eksWorkload\'s detection of the sub-folder Dockerfile that serves static files', async () => {
  const source = await eks.localSource(THREE, READ_BOUNDS);
  const units = eks.unitsFrom({ files: source.files });
  assert.deepEqual(units.map(u => [u.dir, u.stack, u.role]).sort(), [['backend', 'node', 'backend'], ['frontend', 'static', 'frontend']]);
  const model = buildArchitecture(source);
  const procs = model.components.filter(c => ['frontend', 'backend'].includes(c.kind));
  // exactly the units eksWorkload detects, nothing else and nothing missing
  assert.deepEqual(procs.map(c => [c.dir, c.stack]).sort(), units.map(u => [u.dir, u.stack]).sort());
  assert.deepEqual(procs.map(c => c.dir).sort(), eks.classify(source).components.map(c => c.dir).sort());
  const front = procs.find(c => c.kind === 'frontend'), back = procs.find(c => c.kind === 'backend');
  assert.equal(front.port, 8080); assert.equal(back.port, 3000);
  assert.equal(front.facts.webServer, 'nginx');
  assert.equal(model.architecture, 'three-tier');
});

test('the frontend is the public entry point; the backend and the database are not', async () => {
  const r = await build(THREE);
  const comp = k => r.model.components.filter(c => c.kind === k);
  assert.equal(comp('frontend')[0].public, true); assert.equal(comp('backend')[0].public, false);
  assert.equal(comp('container').find(c => c.dir === 'frontend').public, true); assert.equal(comp('container').find(c => c.dir === 'backend').public, false);
  const flows = r.model.flows.map(f => [f.from, f.to]);
  assert.ok(flows.some(([a, b]) => a === 'user' || /^lb:/.test(a) ? b === comp('load_balancer')[0].id || b === comp('frontend')[0].id : false), 'user reaches the edge');
  assert.ok(flows.some(([a, b]) => a === comp('frontend')[0].id && b === comp('backend')[0].id), 'frontend -> backend flow');
  assert.ok(flows.some(([a, b]) => a === comp('load_balancer')[0].id && b === comp('frontend')[0].id), 'the load balancer routes to the frontend');
  assert.ok(flows.some(([a, b]) => a === comp('backend')[0].id && /^db:/.test(b)), 'backend -> database flow');
  assert.ok(!flows.some(([a]) => a === comp('frontend')[0].id && /^db:/.test(flows.find(f => f[0] === a)?.[1] || '')), 'the frontend never talks to the database');
});

// ---- two-tier and three-tier produce different threat sets -------------------------------------------------------
test('two-tier and three-tier fixtures produce different threats, severities and attack surface', async () => {
  const dir = twoTier();
  try {
    const two = await build(dir), three = await build(THREE);
    assert.equal(two.architecture, 'two-tier'); assert.equal(three.architecture, 'three-tier');
    assert.equal(two.summary.total, 17);
    assert.equal(three.summary.total, 18);
    assert.notDeepEqual(two.summary.bySeverity, three.summary.bySeverity);
    assert.notDeepEqual([...keys(two)].sort(), [...keys(three)].sort());
    // the public frontend gets the web-tier threats the single backend used to get
    for (const id of ['TM-I-05', 'TM-D-01']) {
      assert.ok(byRule(three, id).some(t => t.componentKind === 'frontend' && t.exposure === 'public'), `${id} on the frontend`);
      assert.ok(!byRule(three, id).some(t => t.componentKind === 'backend'), `${id} no longer on the (internal) backend`);
      assert.ok(byRule(two, id).some(t => t.componentKind === 'backend'), `${id} on the two-tier application`);
    }
    // the backend behind the frontend is internal: not exposed to the internet, so no CRITICAL "API without authentication"
    const s02two = byRule(two, 'TM-S-02')[0], s02three = byRule(three, 'TM-S-02')[0];
    assert.deepEqual([s02two.exposure, s02two.severity], ['public', 'CRITICAL']);
    assert.deepEqual([s02three.exposure, s02three.severity], ['internal', 'HIGH']);
    assert.equal(three.summary.bySeverity.CRITICAL, 0); assert.equal(two.summary.bySeverity.CRITICAL, 1);
    // attack surface: a public frontend port, an internal backend port and the nginx reverse proxy
    const names = three.attackSurface.entries.map(e => `${e.category}: ${e.name}`);
    assert.ok(names.some(n => /^public_endpoint: Frontend .*port 8080/.test(n)), names.join('\n'));
    assert.ok(names.some(n => /^internal_endpoint: Backend API .*port 3000/.test(n)));
    assert.ok(names.some(n => /^api_routes: Frontend .*reverse proxy \/api\//.test(n)));
    assert.ok(!two.attackSurface.entries.some(e => /reverse proxy/.test(e.name)));
  } finally { rm(dir); }
});

test('a static frontend has no packages: the third-party package threat stays on the backend only', async () => {
  const r = await build(THREE);
  assert.deepEqual(byRule(r, 'TM-T-04').map(t => t.componentKind), ['backend']);
});

// ---- the web-server configuration is read for its facts ------------------------------------------------------------
const SECURE_CONF = `limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
server {
    listen 8080;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    location /api/ { limit_req zone=api burst=20; proxy_pass \${BACKEND_URL}/; }
    location / { try_files $uri /index.html; }
}
`;

test('security headers and rate limiting in the nginx configuration remove the two web-tier threats', async () => {
  const dir = threeTier({ 'frontend/nginx/default.conf.template': SECURE_CONF });
  try {
    const r = await build(dir);
    assert.deepEqual(byRule(r, 'TM-I-05').filter(t => t.componentKind === 'frontend'), []);
    assert.deepEqual(byRule(r, 'TM-D-01').filter(t => t.componentKind === 'frontend'), []);
    assert.equal(r.summary.total, 16);
    const front = r.model.components.find(c => c.kind === 'frontend');
    assert.equal(front.facts.securityHeaders[0].file, 'frontend/nginx/default.conf.template'); assert.equal(front.facts.securityHeaders[0].line, 4);
    assert.equal(front.facts.proxies[0].path, '/api/');
  } finally { rm(dir); }
});

test('DOM XSS in the browser code: innerHTML from variables is a threat with file:line evidence; safe DOM code is not', async () => {
  const bad = threeTier({ 'frontend/public/app.js': "const list = document.getElementById('l');\nfunction render(tasks) {\n  tasks.forEach(function (t) {\n    list.innerHTML += '<li>' + t.title + '</li>';\n  });\n}\n" });
  const clearing = threeTier({ 'frontend/public/app.js': "function clear(list) {\n  list.innerHTML = '';\n}\nfunction render(list, t) {\n  const li = document.createElement('li');\n  li.textContent = t.title;\n  list.appendChild(li);\n}\n" });
  const safe = threeTier({ 'frontend/public/app.js': fs.readFileSync(path.join(__dirname, '../../services-ml/ml-sast/tests/fixtures/taskboard_app.js'), 'utf8') });
  try {
    const r = await build(bad);
    const t = byRule(r, 'TM-T-11');
    assert.equal(t.length, 1); assert.equal(t[0].componentKind, 'frontend'); assert.deepEqual(t[0].references, ['CWE-79', 'A03:2021']);
    assert.deepEqual(t[0].evidence.map(e => [e.file, e.line]), [['frontend/public/app.js', 4]]);
    assert.equal(t[0].severity, 'HIGH'); assert.deepEqual(t[0].controls, ['ML_SAST', 'ML_DAST']);
    assert.deepEqual(byRule(await build(clearing), 'TM-T-11'), [], 'clearing with an empty string and createElement/textContent are safe');
    assert.deepEqual(byRule(await build(safe), 'TM-T-11'), [], 'the real TaskBoard app.js (createElement, textContent, append) is safe');
    // a SAST CWE-79 finding on that file confirms the threat (the status machinery of controls.js)
    const withFinding = tm.applyStatuses(r.threats, { findings: [{ source: 'SAST', references: ['CWE-79'], severity: 'HIGH', status: 'OPEN', location: 'frontend/public/app.js:4' }], completed: { ML_SAST: true } });
    assert.ok(withFinding.find(x => x.ruleId === 'TM-T-11'));
  } finally { rm(bad); rm(clearing); rm(safe); }
});

test('open proxy and directory listing in the nginx configuration', async () => {
  const dir = threeTier({ 'frontend/nginx/default.conf.template': 'server {\n  listen 8080;\n  autoindex on;\n  location /api/ {\n    proxy_pass http://$arg_target/;\n  }\n}\n' });
  try {
    const r = await build(dir);
    assert.deepEqual(byRule(r, 'TM-T-12').map(t => [t.componentKind, t.evidence[0].line]), [['frontend', 5]]);
    assert.deepEqual(byRule(r, 'TM-I-13').map(t => [t.componentKind, t.evidence[0].line]), [['frontend', 3]]);
    // the fixture's own configuration (proxy_pass ${BACKEND_URL}/, no autoindex) triggers neither
    const clean = await build(THREE);
    assert.deepEqual([byRule(clean, 'TM-T-12'), byRule(clean, 'TM-I-13'), byRule(clean, 'TM-T-11')], [[], [], []]);
  } finally { rm(dir); }
});

// ---- nothing else moves ------------------------------------------------------------------------------------------
test('repositories without a static frontend component keep exactly their threat counts', async () => {
  const expected = { 'cloudsentinel-test-flask-postgres': ['two-tier', 16], 'cloudsentinel-test-node-clean': ['one-tier', 13], 'cloudsentinel-test-node-express': ['one-tier', 14],
    'cloudsentinel-test-python-clean': ['one-tier', 12], 'cloudsentinel-test-python-flask': ['one-tier', 12], 'cloudsentinel-test-static-site': ['static', 4], 'cloudsentinel-test-three-tier': ['three-tier', 21] };
  for (const [name, [architecture, total]] of Object.entries(expected)) {
    const r = await build(path.join(FIX, name));
    assert.deepEqual([r.architecture, r.summary.total], [architecture, total], name);
  }
});

test('a root Dockerfile with a sub-folder nginx Dockerfile is still one application (no frontend component)', async () => {
  const d = tmp('tm-root-');
  try {
    copy(path.join(FIX, 'cloudsentinel-test-flask-postgres'), d);
    fs.mkdirSync(path.join(d, 'docs')); fs.writeFileSync(path.join(d, 'docs/Dockerfile'), 'FROM nginx:1.27\nEXPOSE 8080\n');
    const r = await build(d);
    assert.equal(r.model.components.filter(c => c.kind === 'frontend').length, 0);
    assert.equal(r.summary.total, 16);
  } finally { rm(d); }
});

test('the rule table has unique ids and the three frontend rules apply to the frontend only', () => {
  const ids = tm.RULES.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length); assert.equal(tm.RULES.length, 46);
  for (const id of ['TM-T-11', 'TM-T-12', 'TM-I-13']) assert.deepEqual(tm.RULES.find(r => r.id === id).appliesTo, ['frontend']);
});
