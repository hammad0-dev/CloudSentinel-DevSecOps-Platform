'use strict';
// UI review fixes: de-duplicated Dependency / IaC rows with matching totals, governance de-duplication, language
// detection, per-category compliance pass rates, alerts from real events, Loki status, and "Add secret".
// Mock database, kubectl and scripts only: nothing reaches a cluster, GitHub or AWS.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const D = require('../services/findingDedup');
const { chooseLanguage } = require('../services/repoLanguage');
const C = require('../services/governance/complianceResult');
const E = require('../services/eventAlerts');
const T = require('../services/threatDetection');
const S = require('../services/secretsService');
const { selection, filters } = require('../services/governance/query');

const NOW = new Date('2026-11-30T10:00:00Z');

test('dependency rows: one per CVE + package + version, most severe kept; totals equal the rows', () => {
  const c = { pkg_name: 'lodash', pkg_version: '4.17.20', pkg_type: 'npm', license: 'MIT' };
  const v = D.dependencyView([{ ...c, cve_id: 'CVE-1', severity: 'HIGH' }, { ...c, cve_id: 'CVE-1', severity: 'CRITICAL' }, { ...c, cve_id: 'CVE-1', severity: 'HIGH' },
    { ...c, cve_id: 'CVE-2', severity: 'LOW' }, { pkg_name: 'express', pkg_version: '4.0.0', pkg_type: 'npm', license: 'MIT', cve_id: null, severity: null }]);
  assert.equal(v.vulnerable.length, 2);
  assert.deepEqual(v.vulnerable.map(r => [r.cve_id, r.severity, r.duplicate_count]), [['CVE-1', 'CRITICAL', 3], ['CVE-2', 'LOW', 1]]);
  assert.deepEqual(v.summary, { total: 2, critical: 1, high: 0, medium: 0, low: 1, unknown: 0, packages: 2, rawRecords: 4 });
  assert.equal(v.summary.total, v.vulnerable.length, 'totals match the rows');
  assert.deepEqual(v.packages.map(p => [p.pkg_name, p.vulnerabilities]), [['lodash', 2], ['express', 0]]);
  assert.deepEqual(v.licenses, [{ name: 'MIT', value: 2 }]);
});

test('IaC rows: one per misconfiguration + file + line; totals equal the rows', () => {
  const r = { misconfig_id: 'DS002', config_file: 'Dockerfile', start_line: 1, severity: 'HIGH' };
  const v = D.iacView([r, r, { ...r, start_line: 7 }, { ...r, misconfig_id: 'DS026', severity: 'LOW' }]);
  assert.deepEqual([v.findings.length, v.summary.total, v.summary.high, v.summary.low, v.summary.files, v.summary.rawRecords], [3, 3, 2, 1, 1, 4]);
});

test('Dependency and IaC routes read only the latest completed scan\'s rows (earlier scans are history)', async t => {
  const SECRET = 'review-route-secret-0123456789';
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const path = require('node:path'), dbPath = path.join(__dirname, '../db.js'), saved = require.cache[dbPath];
  const queries = [];
  const pool = { query: async (sql, p) => {
    queries.push({ sql, p });
    if (sql.startsWith('SELECT id FROM projects')) return { rows: p[1] === 5 ? [{ id: 4 }] : [] };
    if (/FROM (dependency|iac)_scans WHERE project_id = \$1 ORDER BY/.test(sql)) return { rows: [{ id: 30, status: 'RUNNING' }] };
    if (/FROM (dependency|iac)_scans WHERE project_id = \$1 AND status = 'COMPLETED'/.test(sql)) return { rows: [{ id: 29, completed_at: '2026-11-29T10:00:00Z' }] };
    if (sql.includes('FROM sbom_components')) return { rows: p[1] === 29 ? [{ pkg_name: 'a', pkg_version: '1', cve_id: 'CVE-9', severity: 'HIGH' }, { pkg_name: 'a', pkg_version: '1', cve_id: 'CVE-9', severity: 'HIGH' }] : [] };
    if (sql.includes('FROM iac_findings')) return { rows: p[1] === 29 ? [{ misconfig_id: 'X', config_file: 'main.tf', start_line: 3, severity: 'MEDIUM' }] : [] };
    throw new Error(sql);
  } };
  require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: pool };
  for (const r of ['../routes/dependency', '../routes/iac']) delete require.cache[require.resolve(r)];
  const app = express().use('/api/dependencies', require('../routes/dependency')).use('/api/iac', require('../routes/iac'));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (saved) require.cache[dbPath] = saved; else delete require.cache[dbPath]; for (const r of ['../routes/dependency', '../routes/iac']) delete require.cache[require.resolve(r)]; if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const get = async (u, uid) => { const r = await fetch(`http://127.0.0.1:${s.address().port}${u}`, { headers: uid ? { authorization: `Bearer ${jwt.sign({ id: uid }, SECRET)}` } : {} }); return { status: r.status, body: await r.json() }; };
  const dep = await get('/api/dependencies/4', 5);
  assert.deepEqual([dep.body.latestScan.status, dep.body.resultsScanId, dep.body.vulnerable.length, dep.body.summary.total, dep.body.summary.rawRecords], ['RUNNING', 29, 1, 1, 2]);
  const iac = await get('/api/iac/4', 5);
  assert.deepEqual([iac.body.resultsScanId, iac.body.findings.length, iac.body.summary.total, iac.body.summary.medium], [29, 1, 1, 1]);
  assert.ok(queries.filter(q => /sbom_components|iac_findings/.test(q.sql)).every(q => q.sql.includes('scan_id = $2') && q.p[1] === 29));
  assert.equal((await get('/api/dependencies/4')).status, 401);
  assert.equal((await get('/api/iac/4', 6)).status, 404, 'another user\'s project');
});

test('governance findings are de-duplicated by project + rule / CVE + location in the one shared selection', () => {
  const q = selection(7, filters({ project: '3' }));
  assert.match(q.sql, /PARTITION BY b\.project_id,b\.identity,COALESCE\(b\.location,''\)/);
  assert.match(q.sql, /WHERE dup_rank=1/);
  assert.match(q.sql, /array_agg\(b\.source\) OVER dup AS sources/);
  assert.ok(q.sql.includes('p.user_id=$1'), 'still scoped to the owner');
});

test('language: majority by bytes among programming languages; FastAPI with large HTML templates is Python', () => {
  const fastapi = chooseLanguage({ HTML: 90000, CSS: 20000, Python: 12000, Jinja: 4000, Dockerfile: 300 }, { 'requirements.txt': 'fastapi==0.110.0\nuvicorn\n' });
  assert.deepEqual([fastapi.language, fastapi.framework], ['Python', 'FastAPI']);
  assert.deepEqual(chooseLanguage({ JavaScript: 50000, HTML: 1000 }, { 'package.json': '{}' }).language, 'JavaScript');
  assert.deepEqual(chooseLanguage({ TypeScript: 9000, JavaScript: 3000 }, { 'package.json': '{}' }).language, 'TypeScript');
  assert.deepEqual(chooseLanguage({ HTML: 5000 }, { 'pyproject.toml': '[project]\ndependencies = ["flask>=3"]' }), { language: 'Python', framework: 'Flask', breakdown: [] }, 'templates only: the manifest decides');
  assert.deepEqual(chooseLanguage({ Python: 3000, JavaScript: 5000 }, { 'requirements.txt': 'django\n' }).language, 'Python', 'a Python app with some JS is Python');
  assert.equal(chooseLanguage({}, {}).language, null);
});

test('compliance: per-category pass rate = passed / assessed slots; covering scanner required for PASS; unassessed labelled', () => {
  const owasp = [{ id: 'A03:2021', name: 'Injection', framework: 'OWASP Top 10:2021' }, { id: 'A04:2021', name: 'Insecure Design', framework: 'OWASP Top 10:2021' }, { id: 'A06:2021', name: 'Vulnerable and Outdated Components', framework: 'OWASP Top 10:2021' }];
  const projects = [{ id: 1, name: 'a' }, { id: 2, name: 'b' }, { id: 3, name: 'c' }];
  const findings = [{ id: 9, project_id: 2, source: 'SAST', identity: 'r', location: 'x.py:1', status: 'OPEN', severity: 'HIGH', classification: 'VULNERABILITY', mappings: [{ framework: 'OWASP Top 10:2021', id: 'A03:2021' }] }];
  const scans = [{ project_id: 1, source: 'SAST', details_complete: true }, { project_id: 2, source: 'SAST', details_complete: true }, { project_id: 1, source: 'DEPENDENCY', details_complete: true }];
  const r = C.result(findings, projects, owasp, [], scans);
  const slot = (p, id) => r.owaspSlots.find(s => s.project_id === p && s.id === id);
  assert.deepEqual([slot(1, 'A03:2021').status, slot(2, 'A03:2021').status, slot(3, 'A03:2021').status], ['PASS', 'FAIL', 'NOT_ASSESSED']);
  assert.match(slot(3, 'A03:2021').reason, /No complete SAST or DAST scan/);
  assert.match(slot(1, 'A04:2021').reason, /No scanner in this pipeline can detect this category/);
  assert.deepEqual(C.passRate(r.owaspSlots.filter(s => s.id === 'A03:2021')), { passed: 1, failed: 1, assessed: 2, notAssessed: 1, passRate: 50, notAssessedReason: 'No complete SAST or DAST scan for this project' });
  assert.equal(C.passRate(r.owaspSlots.filter(s => s.id === 'A04:2021')).passRate, null, 'never assessed: no percentage');
  assert.equal(C.passRate(r.owaspSlots.filter(s => s.id === 'A06:2021')).passRate, 100);
  // without scanner coverage (older callers) clean slots are not counted as PASS
  assert.equal(C.result(findings, projects, owasp, []).owaspSlots.filter(s => s.status === 'PASS').length, 0);
});

test('alerts from real events: blocked / NEEDS FIX runs and hardcoded-secret findings with component, time and key', async () => {
  const pool = { query: async (sql) => {
    if (sql.includes('FROM pipeline_executions')) return { rows: [
      { id: 40, project_id: 1, project_name: 'shop', status: 'STAGE_FAILED', failure_reason: 'Dependency gate: 2 critical CVEs', stages_completed: 'SAST', completed_at: '2026-11-30T09:00:00Z' },
      { id: 41, project_id: 1, project_name: 'shop', status: 'NEEDS_FIX', failure_reason: 'Needs fix: Dockerfile line 1', stages_completed: 'SAST,Dependency,IaC', completed_at: '2026-11-30T09:30:00Z' }] };
    if (sql.includes('FROM governance_findings')) return { rows: [
      { id: 7, project_id: 1, project_name: 'shop', source: 'SAST', identity: 'ml:hardcoded:CWE-798', title: 'Hardcoded password', severity: 'MEDIUM', location: 'app/config.py:4', references_json: ['CWE-798'], first_seen: '2026-11-29T00:00:00Z' },
      { id: 8, project_id: 1, project_name: 'shop', source: 'SAST', identity: 'ml:sqli:CWE-89', title: 'SQL injection', severity: 'HIGH', location: 'app/db.py:9', references_json: ['CWE-89'] }] };
    throw new Error(sql);
  } };
  const { detections, cloudTrail } = await E.detectAll({ pool, now: NOW, env: {} });
  assert.equal(cloudTrail, 'off', 'CloudTrail is off unless CLOUDTRAIL_ALERTS=on');
  assert.deepEqual(detections.map(d => [d.rule, d.severity, d.details.key]), [['pipeline_blocked', 'HIGH', 'run:40'], ['pipeline_needs_fix', 'MEDIUM', 'run:41'], ['hardcoded_secret', 'HIGH', 'finding:7']]);
  assert.match(detections[0].details.component, /Pipeline run #40 of shop \(Dependency\)/);
  assert.equal(detections[0].details.eventAt, '2026-11-30T09:00:00Z');
  assert.match(detections[2].details.component, /Code app\/config\.py:4/);
  assert.ok(detections.every(d => d.projectId === 1 && d.source === 'backend' && d.details.description));
});

test('CloudTrail: suspicious calls only (stopped logging, root use, failed sign-in, world-open ingress), only when enabled', async () => {
  const ev = (name, detail, id = name) => ({ EventId: id, EventName: name, EventTime: '2026-11-30T09:00:00Z', CloudTrailEvent: JSON.stringify(detail) });
  const events = [ev('StopLogging', { eventSource: 'cloudtrail.amazonaws.com', userIdentity: { type: 'IAMUser' } }),
    ev('ConsoleLogin', { eventSource: 'signin.amazonaws.com', responseElements: { ConsoleLogin: 'Success' }, userIdentity: { type: 'IAMUser' } }, 'ok-login'),
    ev('ConsoleLogin', { eventSource: 'signin.amazonaws.com', responseElements: { ConsoleLogin: 'Failure' }, userIdentity: { type: 'IAMUser' }, sourceIPAddress: '203.0.113.9' }, 'bad-login'),
    ev('AuthorizeSecurityGroupIngress', { eventSource: 'ec2.amazonaws.com', requestParameters: { cidrIp: '10.0.0.0/16' } }, 'private'),
    ev('AuthorizeSecurityGroupIngress', { eventSource: 'ec2.amazonaws.com', requestParameters: { cidrIp: '0.0.0.0/0' } }, 'open'),
    ev('CreateAccessKey', { eventSource: 'iam.amazonaws.com', userIdentity: { type: 'Root' } })];
  const out = E.cloudTrailFromEvents(events);
  assert.deepEqual(out.map(d => [d.details.eventName, d.severity]), [['StopLogging', 'CRITICAL'], ['ConsoleLogin', 'HIGH'], ['AuthorizeSecurityGroupIngress', 'MEDIUM'], ['CreateAccessKey', 'CRITICAL']]);
  assert.equal(out[3].details.actor, 'root user');
  const calls = [];
  assert.deepEqual(await E.cloudTrailDetections({ lookup: async n => { calls.push(n); return []; }, env: {} }), { status: 'off', detections: [] });
  assert.equal(calls.length, 0);
  assert.equal((await E.cloudTrailDetections({ lookup: async () => events, env: { CLOUDTRAIL_ALERTS: 'on' } })).status, 'observed');
  assert.equal((await E.cloudTrailDetections({ lookup: async () => { throw new Error('denied'); }, env: { CLOUDTRAIL_ALERTS: 'on' } })).status, 'unavailable');
});

test('Kyverno: every blocked admission in a project namespace raises one alert per namespace + policy', () => {
  const at = new Date(NOW.getTime() - 60e3).toISOString();
  const k8s = { pods: [], kyvernoEvents: [
    { reason: 'PolicyViolation', lastTimestamp: at, message: 'Pod p blocked due to the following policies require-run-as-non-root', involvedObject: { kind: 'ClusterPolicy', name: 'require-run-as-non-root', namespace: 'cloudsentinel-p-4' } },
    { reason: 'PolicyViolation', lastTimestamp: at, message: 'Pod q blocked', involvedObject: { kind: 'ClusterPolicy', name: 'require-run-as-non-root', namespace: 'cloudsentinel-p-4' } },
    { reason: 'PolicyViolation', lastTimestamp: at, message: 'audit only: fail', involvedObject: { kind: 'ClusterPolicy', name: 'disallow-latest-tag', namespace: 'cloudsentinel-p-4' } },
    { reason: 'PolicyViolation', lastTimestamp: at, message: 'blocked', involvedObject: { kind: 'ClusterPolicy', name: 'x', namespace: 'kube-system' } }] };
  const d = T.evaluateRules({ k8s, now: NOW.getTime(), rules: T.RULES.filter(r => r.name === 'kyverno_admission_denied') });
  assert.deepEqual(d.map(x => [x.details.key, x.projectId, x.severity]), [['deny:cloudsentinel-p-4:require-run-as-non-root', 4, 'HIGH']]);
  assert.equal(d[0].details.component, 'Namespace cloudsentinel-p-4 (policy require-run-as-non-root)');
});

test('Loki status in plain words: not configured / reachable / unreachable; 401 without a session', async t => {
  const SECRET = 'loki-status-secret-0123456789';
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  let state = { status: 'unreachable', text: 'Loki is not reachable from the backend. Logs and log-based alerts are unavailable until it is.' };
  const db = { query: async () => ({ rows: [{ id: 4 }] }) };
  const app = express().use('/m', require('../routes/monitoring').create({ db, logs: async () => ({ lines: [] }), lokiStatus: async () => state }));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const url = `http://127.0.0.1:${s.address().port}/m/logs/status`;
  assert.equal((await fetch(url)).status, 401);
  const body = await (await fetch(url, { headers: { authorization: `Bearer ${jwt.sign({ id: 1 }, SECRET)}` } })).json();
  assert.deepEqual(body, state);
  const { defaultLokiStatus } = require('../routes/monitoring');
  const off = await defaultLokiStatus({ env: {} });
  assert.equal(off.status, 'not_configured'); assert.doesNotMatch(off.text, /LOKI_URL|[A-Z]+_[A-Z]+/, 'no environment variable names');
  assert.equal((await defaultLokiStatus({ env: { LOKI_URL: 'http://loki:3100' }, http: { get: async () => ({ status: 200 }) } })).status, 'reachable');
  assert.equal((await defaultLokiStatus({ env: { LOKI_URL: 'http://loki:3100' }, http: { get: async () => { throw new Error('ECONNREFUSED'); } } })).status, 'unreachable');
});

// ---- Add secret ------------------------------------------------------------------------------------------------
const owner = { id: 5, email: 'owner@example.test' }, member = { id: 7, email: 'member@example.test' }, stranger = { id: 6, email: 'x@example.test' };
const NS = 'cloudsentinel-p-24';
function secretsDb({ eks = false } = {}) {
  const st = { policies: [] };
  st.query = async (sql, p = []) => {
    const s = sql.replace(/\s+/g, ' ').trim();
    if (s.startsWith('SELECT id, user_id FROM projects WHERE id = $1')) return { rows: p[0] === 24 ? [{ id: 24, user_id: 5 }] : [] };
    if (s.startsWith('SELECT id, user_id, promote_target FROM projects')) return { rows: p[0] === 24 && p[1] === 5 ? [{ id: 24, user_id: 5, promote_target: eks ? 'eks' : 'none' }] : [] };
    if (s.startsWith('SELECT status FROM auto_deployments')) return { rows: eks ? [{ status: 'ACTIVE' }] : [] };
    if (s.startsWith('SELECT promote_result FROM pipeline_executions')) return { rows: [] };
    if (s.startsWith('SELECT role FROM project_members')) return { rows: p[1] === 7 ? [{ role: 'member' }] : [] };
    if (s.startsWith('SELECT namespace, secret_name, rotation_days, expires_at')) return { rows: st.policies };
    if (s.startsWith('INSERT INTO secret_policies')) { st.policies.push({ namespace: p[1], secret_name: p[2], rotation_days: p[3], expires_at: p[4] }); return { rows: [] }; }
    throw new Error(`unexpected SQL ${s}`);
  };
  return st;
}
function kube() {
  const calls = [];
  const kubectl = async (context, args, opts = {}) => {
    calls.push({ context, args, input: opts.input });
    if (args[0] === 'config') return 'minikube\n';
    if (args.includes('namespaces')) return `${NS}\n`;
    if (args.includes('namespace') && args.includes(NS)) return JSON.stringify({ metadata: { name: NS, labels: { owner: 'project-24', 'managed-by': 'cloudsentinel' } } });
    if (args.includes('secrets') && args.some(a => a.startsWith('go-template='))) return 'existing\tOpaque\t2026-11-01T00:00:00Z\t.\t\t\t\n';
    if (args.includes('externalsecrets.external-secrets.io')) return JSON.stringify({ items: [] });
    if (args[0] === 'create') return 'created\n';
    throw new Error(`unexpected ${args.join(' ')}`);
  };
  return { kubectl, calls };
}
const SECRET_VALUE = 'Sup3r-Secret-Value-That-Must-Never-Leak';
const deps = (k, extra = {}) => ({ env: { PROMOTE_KUBE_CONTEXT: 'cloudsentinel-eks' }, now: () => NOW, kubectl: k.kubectl, script: async () => { throw new Error('no'); }, log: { logEvent: () => {} }, ...extra });

test('add secret on Minikube: Kubernetes Secret created from stdin with a policy; the value never comes back or reaches argv / log', async () => {
  const pool = secretsDb(), k = kube(), events = [];
  const r = await S.createSecret(pool, owner, 24, { name: 'payments-api', values: { API_KEY: SECRET_VALUE }, target: 'kubernetes', rotationDays: 30, expiresAt: '2027-01-31' }, deps(k, { log: { logEvent: e => events.push(e) } }));
  assert.equal(r.code, 201);
  assert.deepEqual([r.body.target, r.body.keys, r.body.policy, r.body.cluster], ['kubernetes', 1, { rotationDays: 30, expiresAt: '2027-01-31' }, 'minikube']);
  assert.match(r.body.encryption, /Minikube: stored base64-encoded in etcd, not encrypted at rest/);
  const create = k.calls.find(c => c.args[0] === 'create');
  assert.deepEqual(create.args, ['create', '-f', '/dev/stdin', '-n', NS]);
  const manifest = JSON.parse(create.input);
  assert.deepEqual([manifest.kind, manifest.metadata.namespace, Buffer.from(manifest.data.API_KEY, 'base64').toString()], ['Secret', NS, SECRET_VALUE]);
  assert.ok(!JSON.stringify([r.body, events, k.calls.map(c => c.args), pool.policies]).includes(SECRET_VALUE), 'the value appears only on stdin');
  assert.deepEqual(events.map(e => [e.event, e.detail.keys]), [['secret_created', 1]]);
});

test('add secret on EKS to Secrets Manager: creation script on stdin, ExternalSecret so pods can use it, KMS encryption', async () => {
  const pool = secretsDb({ eks: true }), k = kube(), scripts = [];
  const r = await S.createSecret(pool, owner, 24, { name: 'payments-api', values: { API_KEY: SECRET_VALUE }, target: 'aws-secrets-manager' },
    deps(k, { createScript: async (args, input) => { scripts.push({ args, input }); return { code: 0, stdout: 'created: cloudsentinel/p-24/payments-api\tv-1\n', stderr: '' }; } }));
  assert.equal(r.code, 201);
  assert.deepEqual([r.body.target, r.body.awsSecretId, r.body.versionId], ['aws-secrets-manager', 'cloudsentinel/p-24/payments-api', 'v-1']);
  assert.match(r.body.encryption, /AWS Secrets Manager: encrypted with KMS/);
  assert.deepEqual(scripts[0].args, ['--secret-id', 'cloudsentinel/p-24/payments-api', '--profile', 'cloudsentinel-dev']);
  assert.equal(JSON.parse(scripts[0].input).API_KEY, SECRET_VALUE, 'the value goes to the script on stdin');
  const es = JSON.parse(k.calls.find(c => c.args[0] === 'create').input);
  assert.deepEqual([es.kind, es.spec.dataFrom[0].extract.key, es.spec.target.name], ['ExternalSecret', 'cloudsentinel/p-24/payments-api', 'payments-api']);
  assert.ok(!JSON.stringify(es).includes(SECRET_VALUE) && !JSON.stringify(r.body).includes(SECRET_VALUE));
  assert.equal(k.calls.filter(c => c.context === 'cloudsentinel-eks' && c.args[0] === 'create').length, 1);
});

test('add secret refusals: member 403, stranger 404, existing name 409, AWS not enabled for Minikube 409, bad input 400, route 401', async t => {
  const k = kube();
  const body = { name: 'new-one', values: { KEY: 'v' } };
  assert.equal((await S.createSecret(secretsDb(), member, 24, body, deps(k))).code, 403);
  assert.equal((await S.createSecret(secretsDb(), stranger, 24, body, deps(k))).code, 404);
  assert.equal((await S.createSecret(secretsDb(), owner, 24, { ...body, name: 'existing' }, deps(k))).code, 409);
  assert.equal((await S.createSecret(secretsDb(), owner, 24, { ...body, target: 'both' }, deps(k))).code, 409);
  for (const bad of [{ name: 'Bad Name', values: { K: 'v' } }, { name: 'ok', values: {} }, { name: 'ok', values: { 'bad key!': 'v' } }, { name: 'ok', values: { K: '' } }, { name: 'ok', values: { K: 'v' }, rotationDays: 0 }])
    assert.equal((await S.createSecret(secretsDb(), owner, 24, bad, deps(k))).code, 400, JSON.stringify(bad));
  assert.ok(!k.calls.some(c => c.args[0] === 'create'), 'nothing created on a refusal');
  const SECRET = 'add-secret-route-0123456789'; const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const app = express().use(express.json()).use('/api/secrets', require('../routes/secrets').create({ db: secretsDb(), deps: deps(k) }));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const post = uid => fetch(`http://127.0.0.1:${s.address().port}/api/secrets/projects/24/secrets`, { method: 'POST', headers: { 'content-type': 'application/json', ...(uid ? { authorization: `Bearer ${jwt.sign(uid, SECRET)}` } : {}) }, body: JSON.stringify(body) });
  assert.equal((await post(null)).status, 401);
  assert.equal((await post(member)).status, 403);
  assert.equal((await post(stranger)).status, 404);
  const ok = await post(owner); assert.equal(ok.status, 201);
  assert.ok(!(await ok.text()).includes('"v"'));
});
