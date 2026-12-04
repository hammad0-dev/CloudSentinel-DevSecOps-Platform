'use strict';
// Module 3 (threat modeling): architecture, attack surface, STRIDE rules, severity formula, control mapping.
// Fixtures: the apps in test-fixtures/ plus small inline repositories written to a temporary directory.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tm = require('../services/threatModel');
const severity = require('../services/threatModel/severity');
const { RULES } = require('../services/threatModel/rules');
const { PER_ELEMENT } = require('../services/threatModel/stride');
const { CONTROLS, statusFor } = require('../services/threatModel/controls');

const FIXTURES = path.join(__dirname, '../../test-fixtures');
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-test-'));
test.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));
let n = 0;
function repo(files) {
  const dir = path.join(tmpRoot, `repo-${++n}`);
  for (const [f, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), text); }
  return dir;
}
const model = (files, ctx = {}) => tm.buildThreatModel(repo(files), { projectId: 7, ...ctx });
const ids = m => m.threats.map(t => t.ruleId);
const kinds = m => m.model.components.map(c => c.kind);

// Inline fixtures --------------------------------------------------------------------------------------------------
const SECRET_VALUE = 'Sup3rS3cretValue!42';
const nodeOneTier = {
  'package.json': JSON.stringify({ name: 'one', scripts: { start: 'node app.js' }, dependencies: { express: '4.21.2' } }),
  'app.js': "const express = require('express');\nconst app = express();\napp.get('/', (q, r) => r.send('ok'));\napp.get('/items', (q, r) => r.json([]));\napp.listen(process.env.PORT || 3000);\n",
};
const flaskTwoTier = {
  'requirements.txt': 'Flask==3.1.1\npsycopg2-binary==2.9.10\n',
  'app.py': "import os\nimport psycopg2\nfrom flask import Flask, request\napp = Flask(__name__)\n\ndef db():\n    return psycopg2.connect(host=os.environ.get('DB_HOST'), password=os.environ.get('DB_PASSWORD'), sslmode='disable')\n\n@app.route('/users', methods=['GET'])\ndef users():\n    q = request.args.get('name')\n    cur = db().cursor()\n    cur.execute(f\"SELECT * FROM users WHERE name = '{q}'\")\n    return 'x'\n\nif __name__ == '__main__':\n    app.run(host='0.0.0.0', port=5000, debug=True)\n",
};
const threeTier = {
  'frontend/package.json': JSON.stringify({ name: 'fe', scripts: { start: 'node server.js' }, dependencies: { react: '18.3.1', express: '4.21.2' } }),
  'frontend/server.js': "const express = require('express');\nconst app = express();\napp.get('/', (q, r) => r.send('ui'));\napp.listen(8080);\n",
  'backend/package.json': JSON.stringify({ name: 'be', scripts: { start: 'node server.js' }, dependencies: { express: '4.21.2', mysql2: '3.11.0', helmet: '8.0.0', 'express-rate-limit': '7.4.0', jsonwebtoken: '9.0.2', winston: '3.0.0' } }),
  'backend/server.js': "const express = require('express');\nconst helmet = require('helmet');\nconst rateLimit = require('express-rate-limit');\nconst jwt = require('jsonwebtoken');\nconst winston = require('winston');\nconst app = express();\napp.use(helmet());\napp.post('/api/login', (q, r) => r.json({}));\napp.get('/api/items', (q, r) => r.json([]));\napp.listen(4000);\n",
};
const rootContainer = {
  ...nodeOneTier,
  'Dockerfile': 'FROM node:latest\nWORKDIR /app\nCOPY . .\nENV API_TOKEN=placeholder\nEXPOSE 3000\nCMD ["node","app.js"]\n',
};
const publicLb = {
  ...nodeOneTier,
  'k8s/service.yaml': 'apiVersion: v1\nkind: Service\nmetadata:\n  name: one\nspec:\n  type: LoadBalancer\n  ports:\n    - port: 80\n      targetPort: 3000\n',
  'k8s/deployment.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: one\nspec:\n  template:\n    spec:\n      containers:\n        - name: one\n          image: one:1.0\n          securityContext:\n            privileged: true\n',
};
const loginApp = {
  'package.json': JSON.stringify({ name: 'auth', scripts: { start: 'node app.js' }, dependencies: { express: '4.21.2' } }),
  'app.js': `const express = require('express');\nconst app = express();\nconst SESSION_SECRET = '${SECRET_VALUE}';\napp.post('/login', (q, r) => r.json({}));\napp.post('/register', (q, r) => r.json({}));\napp.get('/admin/users', (q, r) => r.json([]));\napp.listen(3000);\n`,
};
const staticSite = { 'index.html': '<!doctype html><html><body>hi</body></html>' };
const unsupported = { 'go.mod': 'module example.com/x\n', 'main.go': 'package main\n', 'Dockerfile': 'FROM golang:1.22\nEXPOSE 8080\n' };

// Architecture (FE-1, FE-2) ----------------------------------------------------------------------------------------
test('architecture: every repository in test-fixtures/ is modeled without errors', async () => {
  const expected = { 'cloudsentinel-test-flask-postgres': 'two-tier', 'cloudsentinel-test-node-clean': 'one-tier', 'cloudsentinel-test-node-express': 'one-tier',
    'cloudsentinel-test-python-clean': 'one-tier', 'cloudsentinel-test-python-flask': 'one-tier', 'cloudsentinel-test-static-site': 'static', 'cloudsentinel-test-three-tier': 'three-tier' };
  for (const [dir, arch] of Object.entries(expected)) {
    const m = await tm.buildThreatModel(path.join(FIXTURES, dir), { projectId: 1 });
    assert.equal(m.architecture, arch, dir);
    assert.ok(m.model.components.length >= 3, dir);
    for (const c of m.model.components) { assert.ok(['external_entity', 'process', 'data_store'].includes(c.type)); assert.ok(c.evidence.length, `${dir} ${c.id} has evidence`); }
  }
});

test('architecture: one-tier Node, two-tier Flask + PostgreSQL, three-tier React + Express + MySQL', async () => {
  const one = await model(nodeOneTier);
  assert.equal(one.architecture, 'one-tier');
  assert.deepEqual(kinds(one).filter(k => ['frontend', 'backend', 'database'].includes(k)), ['backend']);
  const app = one.model.components.find(c => c.kind === 'backend');
  assert.equal(app.framework, 'express'); assert.equal(app.port, 3000); assert.equal(app.public, true);
  assert.deepEqual(one.model.routes.map(r => `${r.method} ${r.path}`), ['GET /', 'GET /items']);

  const two = await model(flaskTwoTier);
  assert.equal(two.architecture, 'two-tier');
  const db = two.model.components.find(c => c.kind === 'database');
  assert.equal(db.name, 'PostgreSQL database'); assert.equal(db.boundary, 'data');
  const dbFlow = two.model.flows.find(f => f.to === db.id);
  assert.equal(dbFlow.protocol, 'postgresql'); assert.equal(dbFlow.crossesTrustBoundary, true); assert.equal(dbFlow.tls.state, 'off');
  assert.deepEqual(two.model.routes.map(r => [r.method, r.path, r.line]), [['GET', '/users', 9]]);

  const three = await model(threeTier);
  assert.equal(three.architecture, 'three-tier');
  const fe = three.model.components.find(c => c.kind === 'frontend'), be = three.model.components.find(c => c.kind === 'backend');
  assert.equal(fe.public, true); assert.equal(be.public, false, 'a backend behind a frontend is cluster-internal');
  assert.ok(three.model.flows.some(f => f.from === fe.id && f.to === be.id));
  assert.ok(three.model.components.some(c => c.kind === 'database' && /MySQL/.test(c.name)));
  assert.deepEqual(three.model.trustBoundaries.map(b => b.id), ['internet', 'build', 'cluster', 'data']);
  assert.ok(three.model.routes.find(r => r.path === '/api/login').auth);
});

test('architecture: static site and an unsupported layout are modeled as static / partial, never a crash', async () => {
  const s = await model(staticSite);
  assert.equal(s.architecture, 'static');
  assert.ok(s.model.components.some(c => c.id === 'static-site'));
  const p = await model(unsupported);
  assert.equal(p.architecture, 'partial'); assert.equal(p.partial, true);
  assert.ok(p.notes.some(x => /Python|Node/.test(x)));
  const empty = await model({ 'README.md': 'nothing' });
  assert.equal(empty.architecture, 'partial');
  assert.ok(Array.isArray(empty.threats));
  const bad = await model({ 'package.json': '{ not json' });
  assert.equal(bad.architecture, 'partial');
});

// Attack surface (FE-4) --------------------------------------------------------------------------------------------
test('attack surface: public LoadBalancer, root container, routes, database port and webhook', async () => {
  const lb = await model(publicLb);
  const pub = lb.attackSurface.entries.filter(e => e.category === 'public_endpoint');
  assert.ok(pub.some(e => /LoadBalancer/.test(e.name) && e.evidence[0].file === 'k8s/service.yaml' && e.evidence[0].line === 6));
  const container = lb.attackSurface.entries.find(e => e.category === 'container_interface');
  assert.ok(container.issues.includes('privileged'));
  assert.ok(lb.attackSurface.entries.some(e => e.category === 'ci_webhook'));

  const root = await model(rootContainer);
  const c = root.attackSurface.entries.find(e => e.category === 'container_interface');
  assert.ok(c.issues.includes('runs as root'));
  assert.ok(c.issues.some(i => /API_TOKEN/.test(i)));
  assert.ok(root.attackSurface.entries.some(e => e.detail === 'Dockerfile EXPOSE' && e.port === 3000));

  const login = await model(loginApp);
  const api = login.attackSurface.entries.find(e => e.category === 'api_routes');
  assert.equal(api.authenticated, false);
  assert.deepEqual(api.routes.filter(r => r.auth).map(r => r.path), ['/login', '/register']);
  assert.deepEqual(api.routes.filter(r => r.admin).map(r => r.path), ['/admin/users']);

  const compose = await model({ ...flaskTwoTier, 'docker-compose.yml': 'services:\n  web:\n    build: .\n  db:\n    image: postgres:16\n    ports:\n      - "5432:5432"\n' });
  const dbPort = compose.attackSurface.entries.find(e => e.category === 'database_port');
  assert.equal(dbPort.exposure, 'public');
  assert.deepEqual(dbPort.evidence[0], { file: 'docker-compose.yml', line: 7 });
});

// STRIDE rules (FE-3) -----------------------------------------------------------------------------------------------
test('rules: at least 25, all six STRIDE categories, valid fields and controls that exist', () => {
  assert.ok(RULES.length >= 25, `${RULES.length} rules`);
  assert.equal(new Set(RULES.map(r => r.id)).size, RULES.length, 'unique ids');
  for (const cat of ['S', 'T', 'R', 'I', 'D', 'E']) assert.ok(RULES.some(r => r.stride.includes(cat)), `category ${cat}`);
  const typeOf = { user: 'external_entity', github: 'external_entity', flow: 'data_flow', database: 'data_store', secret_store: 'data_store' };
  for (const r of RULES) {
    assert.ok(r.title && r.description && r.impactText, r.id);
    assert.ok(r.mitigation.length >= 1 && r.mitigation.every(m => m.length > 20), `${r.id} mitigation is specific`);
    assert.ok(r.references.length && r.references.every(x => /^(CWE-\d+|A\d{2}:2021)$/.test(x)), `${r.id} references`);
    assert.ok(r.controls.every(c => CONTROLS[c]), `${r.id} controls exist`);
    assert.ok(['credentials', 'secrets', 'user_data', 'availability', 'other'].includes(r.impact));
    for (const k of r.appliesTo) assert.ok(r.stride.some(s => PER_ELEMENT[typeOf[k] || 'process'].includes(s)), `${r.id} has a category valid for ${k}`);
  }
});

test('threats: every threat has a STRIDE category valid for its element, severity, mitigation, evidence and rule id', async () => {
  const all = [];
  for (const f of [nodeOneTier, flaskTwoTier, threeTier, rootContainer, publicLb, loginApp, staticSite, unsupported]) all.push(...(await model(f)).threats);
  for (const dir of fs.readdirSync(FIXTURES)) all.push(...(await tm.buildThreatModel(path.join(FIXTURES, dir), { projectId: 1 })).threats);
  assert.ok(all.length > 100);
  for (const t of all) {
    assert.ok(t.stride.length >= 1 && t.stride.every(s => PER_ELEMENT[t.elementType].includes(s)), `${t.ruleId} on ${t.elementType}`);
    assert.ok(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(t.severity));
    assert.ok(t.mitigation.length && t.evidence.length && t.evidence.every(e => e.file), t.ruleId);
    assert.match(t.ruleId, /^TM-[STRIDE]-\d{2}$/);
    assert.match(t.fingerprint, /^[a-f0-9]{64}$/);
  }
});

test('threats: the inline fixtures trigger the expected rules with file and line', async () => {
  const two = await model(flaskTwoTier);
  const sqli = two.threats.find(t => t.ruleId === 'TM-T-01');
  assert.deepEqual(sqli.evidence[0], { file: 'app.py', line: 13, note: 'query built from strings' });
  assert.ok(ids(two).includes('TM-I-03'), 'debug=True');
  assert.equal(two.threats.find(t => t.ruleId === 'TM-T-08').evidence[0].line, 7, 'sslmode=disable');

  const root = await model(rootContainer);
  assert.ok(['TM-E-01', 'TM-T-05', 'TM-I-08'].every(id => ids(root).includes(id)));
  assert.equal(root.threats.find(t => t.ruleId === 'TM-T-05').evidence[0].line, 1);

  const lb = await model(publicLb);
  assert.ok(ids(lb).includes('TM-E-02') && ids(lb).includes('TM-D-02') && ids(lb).includes('TM-S-05'));

  const login = await model(loginApp);
  for (const id of ['TM-S-01', 'TM-S-03', 'TM-I-01', 'TM-I-07', 'TM-E-04', 'TM-R-02']) assert.ok(ids(login).includes(id), id);

  // Controls detected in code suppress their threats.
  const three = await model(threeTier);
  const be = three.threats.filter(t => t.componentId === 'backend:backend').map(t => t.ruleId);
  for (const id of ['TM-S-01', 'TM-S-02', 'TM-I-05', 'TM-R-01', 'TM-D-01']) assert.ok(!be.includes(id), `${id} suppressed by helmet/rate limit/jwt/winston`);
  // A generated (non-root) Dockerfile does not produce container root threats.
  assert.ok(!ids(await model(nodeOneTier)).includes('TM-E-01'));
});

test('secret values are never stored: only names and file:line', async () => {
  const m = await model({ ...loginApp, '.env.example': `DB_PASSWORD=${SECRET_VALUE}\nAPI_KEY=abc\n`, 'config.js': `const apiKey = process.env.API_KEY;\nmodule.exports = { apiKey, password: "${SECRET_VALUE}" };\n` });
  const text = JSON.stringify(m);
  assert.ok(!text.includes(SECRET_VALUE), 'secret value absent from the whole model');
  const secrets = m.model.components.find(c => c.kind === 'secret_store');
  assert.ok(secrets.facts.names.includes('DB_PASSWORD') && secrets.facts.names.includes('API_KEY'));
  const lit = m.threats.find(t => t.ruleId === 'TM-I-01');
  assert.deepEqual(lit.evidence.map(e => `${e.file}:${e.line}`).sort(), ['app.js:3', 'config.js:2']);
  // A path or a reference to the environment is not a hard-coded secret.
  const fp = await model({ ...nodeOneTier, 'cfg.js': "const SECRET_DIR = '/var/run/secrets/app';\nconst password = process.env.DB_PASSWORD || '';\n" });
  assert.ok(!ids(fp).includes('TM-I-01'));
});

// Severity (FR-10.4) ------------------------------------------------------------------------------------------------
test('severity: likelihood x impact with the documented bands', () => {
  const c = (exposure, impact, noAuth) => severity.compute({ exposure, impact, noAuth });
  assert.deepEqual([c('public', 'credentials', true).score, c('public', 'credentials', true).severity], [12, 'CRITICAL']);
  assert.deepEqual([c('public', 'user_data', true).score, c('public', 'user_data', true).severity], [8, 'CRITICAL']);
  assert.deepEqual([c('public', 'user_data').score, c('public', 'user_data').severity], [6, 'HIGH']);
  assert.deepEqual([c('internal', 'secrets').score, c('internal', 'secrets').severity], [6, 'HIGH']);
  assert.deepEqual([c('internal', 'credentials', true).score, c('internal', 'credentials', true).severity], [9, 'CRITICAL']);
  assert.deepEqual([c('public', 'availability', true).score, c('public', 'availability', true).severity], [4, 'MEDIUM']);
  assert.deepEqual([c('build-only', 'credentials').score, c('build-only', 'credentials').severity], [3, 'MEDIUM']);
  assert.deepEqual([c('internal', 'availability').score, c('internal', 'availability').severity], [2, 'LOW']);
  assert.deepEqual([c('build-only', 'other').score, c('build-only', 'other').severity], [1, 'LOW']);
  assert.equal(severity.band(7), 'HIGH'); assert.equal(severity.band(5), 'MEDIUM');
  assert.throws(() => c('nowhere', 'other'));
  assert.match(severity.FORMULA, /CRITICAL >= 8, HIGH 6-7, MEDIUM 3-5, LOW 1-2/);
});

test('severity: stored scores match the formula; no-auth raises route-based threats only', async () => {
  const m = await model(loginApp);
  for (const t of m.threats) assert.equal(t.likelihoodScore * t.impactScore, t.score);
  const s02 = m.threats.find(t => t.ruleId === 'TM-S-02');
  assert.equal(s02.noAuth, true); assert.equal(s02.likelihoodScore, 4); assert.equal(s02.severity, 'CRITICAL');
  const t04 = m.threats.find(t => t.ruleId === 'TM-T-04');
  assert.equal(t04.noAuth, false); assert.equal(t04.likelihoodScore, 3);
});

// Controls and statuses (FE-5) --------------------------------------------------------------------------------------
test('controls: only controls that exist, mapped to orchestrator stage names', () => {
  const orchestrator = fs.readFileSync(path.join(__dirname, '../services/orchestrator.js'), 'utf8');
  for (const c of Object.values(CONTROLS)) if (c.pipeline) assert.ok(orchestrator.includes(`"${c.stage}"`) || orchestrator.includes(`'${c.stage}'`), `${c.name} stage ${c.stage}`);
  for (const c of Object.values(CONTROLS)) for (const f of c.where.split(', ')) assert.ok(fs.existsSync(path.join(__dirname, '../..', f.replace(/^backend\//, 'backend/'))), `${c.name}: ${f} exists`);
});

test('statuses: CONFIRMED with linked finding, MITIGATED, NOT_COVERED and PENDING', async () => {
  const m = await model(flaskTwoTier);
  const pending = m.threats.find(t => t.ruleId === 'TM-T-01');
  assert.equal(pending.status, 'PENDING', 'mapped controls have not run yet');
  assert.equal(m.threats.find(t => t.ruleId === 'TM-T-08').status, 'NOT_COVERED', 'no stage checks database TLS');

  const finding = { source: 'SAST', identity: 'ml-sast:CWE-89', title: 'SQL injection', severity: 'HIGH', location: 'app.py:13', references: ['CWE-89'], evidence: { scanId: '41', sourceRecordId: '900' } };
  const evidence = { executionId: 5, ran: { ML_SAST: true, DEPENDENCY: true, IAC: true }, findings: [finding], kyverno: null };
  const after = tm.applyStatuses(m.threats, evidence);
  const sqli = after.find(t => t.ruleId === 'TM-T-01');
  assert.equal(sqli.status, 'CONFIRMED');
  assert.deepEqual(sqli.linkedFindings[0], { source: 'SAST', identity: 'ml-sast:CWE-89', title: 'SQL injection', severity: 'HIGH', location: 'app.py:13', references: ['CWE-89'], scanId: '41', sourceRecordId: '900' });
  assert.equal(after.find(t => t.ruleId === 'TM-T-04').status, 'MITIGATED', 'dependency scan ran and reported nothing');
  assert.equal(after.find(t => t.ruleId === 'TM-I-04')?.status ?? 'PENDING', 'PENDING');
  assert.equal(after.find(t => t.ruleId === 'TM-S-05').status, 'PENDING', 'DAST did not run (pipeline stopped early)');
  assert.equal(after.find(t => t.ruleId === 'TM-T-08').status, 'NOT_COVERED');
  const sum = tm.summarize(after);
  assert.equal(sum.byStatus.CONFIRMED + sum.byStatus.MITIGATED + sum.byStatus.NOT_COVERED + sum.byStatus.PENDING, sum.total);
});

test('statuses: Kyverno denial confirms the container threat; SAST findings in another component do not', async () => {
  const lb = await model(publicLb);
  const after = tm.applyStatuses(lb.threats, { ran: { KYVERNO: true }, findings: [], kyverno: { ran: true, violations: [{ policy: 'disallow-privileged', rule: 'privileged-containers', message: 'Privileged mode is disallowed' }] } });
  const e02 = after.find(t => t.ruleId === 'TM-E-02');
  assert.equal(e02.status, 'CONFIRMED'); assert.equal(e02.linkedFindings[0].source, 'KYVERNO');
  assert.equal(after.find(t => t.ruleId === 'TM-D-02').status, 'MITIGATED');

  const three = await model({ ...threeTier, 'frontend/server.js': threeTier['frontend/server.js'] + "const db = { query(){} };\ndb.query(`SELECT * FROM x WHERE id = ${1}`);\n", 'backend/q.js': "pool.query(`SELECT * FROM t WHERE id = ${id}`);\n" });
  const rule = RULES.find(r => r.id === 'TM-T-01');
  const feThreat = three.threats.find(t => t.ruleId === 'TM-T-01' && t.componentId === 'frontend:frontend');
  const backendFinding = { source: 'SAST', identity: 'x', title: 'SQL', references: ['CWE-89'], location: 'backend/q.js:1' };
  assert.equal(statusFor(rule, feThreat, { ran: { ML_SAST: true }, findings: [backendFinding] }).status, 'MITIGATED');
  const beThreat = three.threats.find(t => t.ruleId === 'TM-T-01' && t.componentId === 'backend:backend');
  assert.equal(statusFor(rule, beThreat, { ran: { ML_SAST: true }, findings: [backendFinding] }).status, 'CONFIRMED');
});

test('summary counts by severity, STRIDE category and status', async () => {
  const m = await model(loginApp);
  assert.equal(Object.values(m.summary.bySeverity).reduce((a, b) => a + b, 0), m.threats.length);
  assert.equal(m.summary.total, m.threats.length);
  assert.equal(m.summary.byStride.S, m.threats.filter(t => t.stride.includes('S')).length);
  assert.ok(m.formula && m.method);
});

// Pipeline report (Module 12 timeline): the Threat model row is first, and only for runs that have a model.
test('execution report: Threat model stage row first; runs without a model are unchanged', () => {
  const R = require('../services/executionReport');
  const exec = { status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC' };
  const without = R.stages(exec, {});
  assert.ok(!without.some(s => s.stage === 'Threat model'));
  const withTm = R.stages(exec, { threatModel: { id: 3, status: 'COMPLETED', threat_count: 12, created_at: '2026-12-03T10:00:00Z', summary_json: { durationMs: 1800, bySeverity: { CRITICAL: 1 } } } });
  assert.equal(withTm[0].stage, 'Threat model'); assert.equal(withTm[0].result, 'COMPLETED'); assert.equal(withTm[0].threats, 12); assert.equal(withTm[0].durationMs, 1800);
  assert.deepEqual(withTm.slice(1).map(s => s.stage), without.map(s => s.stage));
  const skipped = R.stages(exec, { threatModel: { id: 4, status: 'SKIPPED', error: 'Threat model skipped: git clone failed' } });
  assert.equal(skipped[0].result, 'SKIPPED'); assert.match(skipped[0].reason, /clone failed/);
});
