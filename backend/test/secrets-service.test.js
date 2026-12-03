'use strict';
// Secrets service and routes (services/secretsService.js, routes/secrets.js): roles (owner / member / platform admin),
// policies for Minikube and EKS, type policies inherited by new secrets, rotation (Kubernetes Secret and AWS Secrets
// Manager), injection report, members, expiry emails. Database, kubectl and the rotation script are mocked; nothing
// reaches a cluster or AWS.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const S = require('../services/secretsService');
const inv = require('../services/secretsInventory');

const NOW = new Date('2026-11-29T10:00:00Z');
const NS = 'cloudsentinel-p-24';
const owner = { id: 5, email: 'owner@example.test' }, member = { id: 7, email: 'member@example.test' }, admin = { id: 8, email: 'admin@example.test' }, stranger = { id: 6, email: 'someone@example.test' };
const ENV = { SECRETS_ADMIN_EMAILS: 'admin@example.test', KUBERNETES_MINIKUBE_CONTEXT: 'minikube', PROMOTE_KUBE_CONTEXT: 'cloudsentinel-eks' };
const tab = (...c) => c.join('\t');
const SECRET_LINES = [
  tab('p24-app-secrets', 'Opaque', '2026-11-01T10:00:00Z', '..', '', 'managed-by=cloudsentinel;', '2026-11-01T10:00:00Z,'),
  tab('p24-tls', 'kubernetes.io/tls', '2026-10-01T10:00:00Z', '..', '', '', ''),
  tab('p24-new', 'Opaque', '2026-11-28T10:00:00Z', '.', '', '', ''),
].join('\n') + '\n';
const DEPLOYMENTS = { items: [{ metadata: { name: 'p24-app', namespace: NS }, spec: { template: { spec: {
  containers: [{ name: 'web', envFrom: [{ secretRef: { name: 'p24-app-secrets' } }, { configMapRef: { name: 'cfg' } }],
    env: [{ name: 'PLAIN', value: 'not-a-secret-but-never-returned' }, { name: 'TOKEN', valueFrom: { secretKeyRef: { name: 'p24-new', key: 'TOKEN' } } }],
    volumeMounts: [{ name: 'certs', mountPath: '/etc/tls' }] }],
  volumes: [{ name: 'certs', secret: { secretName: 'p24-tls' } }, { name: 'proj', projected: { sources: [{ secret: { name: 'p24-proj' } }] } }],
  imagePullSecrets: [{ name: 'regcred' }] } } } }] };

function kube({ eks = false, externalSecret = null, keys = 'API_KEY\nDB_PASSWORD\n', fail = null } = {}) {
  const calls = [];
  const kubectl = async (context, args, opts = {}) => {
    calls.push({ context, args, input: opts.input });
    if (fail) throw new Error(fail);
    const has = (...xs) => xs.every(x => args.includes(x));
    if (args[0] === 'config') return 'minikube\n';
    if (has('namespaces')) return `${NS}\n`;
    if (has('get', 'namespace', NS)) return JSON.stringify({ metadata: { name: NS, labels: { owner: 'project-24', 'managed-by': 'cloudsentinel' } } });
    if (has('get', 'secrets') && args.some(a => a.startsWith('go-template='))) return SECRET_LINES;
    if (has('get', 'secret') && args.some(a => a === `go-template=${S.KEY_NAMES_TEMPLATE}`)) return keys;
    if (has('get', 'deployments')) return JSON.stringify(DEPLOYMENTS);
    if (has('get', 'externalsecrets.external-secrets.io')) { if (!externalSecret) throw new Error('the server doesn\'t have a resource type "externalsecrets"'); return JSON.stringify({ items: [externalSecret] }); }
    if (['patch', 'annotate', 'rollout'].includes(args[0])) return 'ok\n';
    throw new Error(`unexpected kubectl ${args.join(' ')}`);
  };
  return { kubectl, calls, eks };
}

function db({ eks = false, missing = [], policies = [], types = [], rotations = [], members = [{ project_id: 24, user_id: 7 }] } = {}) {
  const st = { policies: [...policies], types: [...types], rotations: [...rotations], members: [...members], notices: [], queries: [] };
  const users = [owner, member, admin, stranger].map(u => ({ ...u, full_name: u.email.split('@')[0] }));
  const miss = t => { if (missing.includes(t)) throw Object.assign(new Error(`relation "${t}" does not exist`), { code: '42P01' }); };
  st.query = async (sql, p = []) => {
    st.queries.push({ sql, p });
    const s = sql.replace(/\s+/g, ' ').trim();
    if (s.startsWith('SELECT id, user_id FROM projects WHERE id = $1')) return { rows: p[0] === 24 ? [{ id: 24, user_id: 5 }] : [] };
    if (s.startsWith('SELECT id, user_id, promote_target FROM projects')) return { rows: p[0] === 24 && p[1] === 5 ? [{ id: 24, user_id: 5, promote_target: eks ? 'eks' : 'none' }] : [] };
    if (s.startsWith('SELECT status FROM auto_deployments')) return { rows: eks ? [{ status: 'ACTIVE' }] : [] };
    if (s.startsWith('SELECT promote_result FROM pipeline_executions')) return { rows: [] };
    if (s.startsWith('SELECT role FROM project_members')) { miss('project_members'); return { rows: st.members.filter(m => m.project_id === p[0] && m.user_id === p[1]).map(() => ({ role: 'member' })) }; }
    if (s.startsWith('SELECT namespace, secret_name, rotation_days, expires_at')) { miss('secret_policies'); return { rows: st.policies }; }
    if (s.startsWith('SELECT secret_type, rotation_days')) { miss('secret_type_policies'); return { rows: st.types }; }
    if (s.startsWith('SELECT DISTINCT ON (namespace, secret_name)')) { miss('secret_rotations'); return { rows: st.rotations }; }
    if (s.startsWith('INSERT INTO secret_policies')) { miss('secret_policies'); st.policies = st.policies.filter(x => !(x.namespace === p[1] && x.secret_name === p[2])); st.policies.push({ namespace: p[1], secret_name: p[2], rotation_days: p[3], expires_at: p[4], updated_at: NOW }); return { rows: [] }; }
    if (s.startsWith('DELETE FROM secret_policies')) { st.policies = st.policies.filter(x => !(x.namespace === p[1] && x.secret_name === p[2])); return { rows: [] }; }
    if (s.startsWith('INSERT INTO secret_type_policies')) { miss('secret_type_policies'); st.types = st.types.filter(x => x.secret_type !== p[1]); st.types.push({ secret_type: p[1], rotation_days: p[2], updated_at: NOW }); return { rows: [] }; }
    if (s.startsWith('DELETE FROM secret_type_policies')) { st.types = st.types.filter(x => x.secret_type !== p[1]); return { rows: [] }; }
    if (s.startsWith('INSERT INTO secret_rotations')) { miss('secret_rotations'); st.rotations.push({ namespace: p[1], secret_name: p[2], target: p[3], keys: p[4], restarted: p[5], version_id: p[6], rotated_by: p[7], rotated_by_email: p[8], rotated_at: NOW }); return { rows: [{ rotated_at: NOW }] }; }
    if (s.startsWith('SELECT m.user_id')) { miss('project_members'); return { rows: st.members.filter(m => m.project_id === p[0]).map(m => ({ user_id: m.user_id, full_name: 'm', email: users.find(u => u.id === m.user_id).email, created_at: NOW })) }; }
    if (s.startsWith('SELECT id FROM users WHERE lower(email)')) return { rows: users.filter(u => u.email === p[0]).map(u => ({ id: u.id })) };
    if (s.startsWith('INSERT INTO project_members')) { miss('project_members'); if (!st.members.some(m => m.user_id === p[1])) st.members.push({ project_id: p[0], user_id: p[1] }); return { rows: [] }; }
    if (s.startsWith('DELETE FROM project_members')) { const before = st.members.length; st.members = st.members.filter(m => !(m.project_id === p[0] && m.user_id === p[1])); return { rowCount: before - st.members.length, rows: [] }; }
    if (s.startsWith('SELECT id, name FROM projects WHERE user_id')) return { rows: p[0] === 5 ? [{ id: 24, name: 'shop' }] : [] };
    if (s.startsWith('SELECT p.id, p.name FROM project_members')) return { rows: st.members.filter(m => m.user_id === p[0]).map(() => ({ id: 24, name: 'shop' })) };
    if (s.startsWith('SELECT s.project_id, s.namespace')) return { rows: st.policies.filter(x => x.expires_at).map(x => ({ project_id: 24, namespace: x.namespace, secret_name: x.secret_name, expires_at: x.expires_at, project_name: 'shop', email: owner.email })) };
    if (s.startsWith('INSERT INTO secret_expiry_notices')) { const k = p.join('|'); if (st.notices.includes(k)) return { rows: [] }; st.notices.push(k); return { rows: [{ project_id: p[0] }] }; }
    if (s.startsWith('SELECT namespace, secret_name, rotation_days, expires_at FROM secret_policies')) return { rows: st.policies };
    throw new Error(`unexpected SQL ${s}`);
  };
  return st;
}
const deps = (k, extra = {}) => ({ env: ENV, now: () => NOW, kubectl: k.kubectl, script: async () => { throw new Error('script not expected'); }, log: { logEvent: () => {} }, ...extra });

test('roles: owner, platform admin and read-only member see the secrets; anyone else 404; invalid id 400', async () => {
  const pool = db(), k = kube();
  for (const [u, role] of [[owner, 'owner'], [admin, 'admin'], [member, 'member']]) {
    const r = await S.list(pool, u, 24, deps(k));
    assert.equal(r.code, 200); assert.equal(r.body.role, role);
    assert.equal(r.body.canEditPolicies, role !== 'member'); assert.equal(r.body.canRotate, role !== 'member');
    assert.ok(r.body.secrets.every(s => s.role === role && s.canEditPolicies === (role !== 'member') && s.value === inv.MASK));
  }
  assert.deepEqual((await S.list(pool, stranger, 24, deps(k))).code, 404);
  assert.deepEqual((await S.list(pool, owner, 999, deps(k))).code, 404);
  assert.deepEqual((await S.list(pool, owner, 'x', deps(k))).code, 400);
  // without the members table a member is just another user
  assert.equal((await S.list(db({ missing: ['project_members'] }), member, 24, deps(k))).code, 404);
});

test('listing: own and inherited type policies, last rotation, injection (names only) on every row; never a value', async () => {
  const pool = db({ policies: [{ namespace: NS, secret_name: 'p24-app-secrets', rotation_days: 30, expires_at: '2026-12-05', updated_at: NOW }],
    types: [{ secret_type: 'Opaque', rotation_days: 90, updated_at: NOW }],
    rotations: [{ namespace: NS, secret_name: 'p24-app-secrets', target: 'kubernetes', rotated_at: new Date('2026-11-20T00:00:00Z'), rotated_by_email: owner.email }] });
  const k = kube();
  const { body } = await S.list(pool, owner, 24, deps(k));
  const byName = Object.fromEntries(body.secrets.map(s => [s.name, s]));
  assert.deepEqual(byName['p24-app-secrets'].policy, { rotationDays: 30, expiresAt: '2026-12-05', updatedAt: NOW.toISOString(), inherited: false });
  assert.equal(byName['p24-app-secrets'].expiry.status, 'EXPIRING_SOON');
  assert.deepEqual(byName['p24-app-secrets'].lastRotation, { at: '2026-11-20T00:00:00.000Z', by: owner.email, target: 'kubernetes' });
  assert.equal(byName['p24-app-secrets'].lastChangedAt, '2026-11-20T00:00:00.000Z', 'a rotation counts as a change');
  assert.deepEqual(byName['p24-new'].policy, { rotationDays: 90, expiresAt: null, updatedAt: NOW.toISOString(), inherited: true, fromType: 'Opaque' }, 'a new secret inherits its type policy');
  assert.equal(byName['p24-tls'].policy, null);
  assert.equal(byName['p24-tls'].canRotate, false); assert.match(byName['p24-tls'].rotateBlockedReason, /TLS/);
  assert.deepEqual(byName['p24-app-secrets'].usedBy, [{ deployment: 'p24-app', via: 'envFrom', container: 'web' }]);
  assert.deepEqual(byName['p24-new'].usedBy, [{ deployment: 'p24-app', via: 'env', container: 'web', key: 'TOKEN', variable: 'TOKEN' }]);
  assert.deepEqual(byName['p24-tls'].usedBy, [{ deployment: 'p24-app', via: 'volume', volume: 'certs', container: 'web', mountPath: '/etc/tls' }]);
  assert.deepEqual(body.typePolicies, [{ type: 'Opaque', rotationDays: 90, updatedAt: NOW.toISOString() }]);
  const text = JSON.stringify(body);
  assert.doesNotMatch(text, /not-a-secret-but-never-returned/, 'plain env values are never returned');
  assert.ok(!k.calls.some(c => c.args.includes('yaml') || (c.args.includes('secret') && c.args.includes('json'))), 'Secret objects are never fetched as JSON/YAML');
});

test('injection report: envFrom, env valueFrom, volumes, projected volumes and image pull secrets; names only', () => {
  const [d] = S.injectionFrom(DEPLOYMENTS, NS);
  assert.equal(d.deployment, 'p24-app');
  assert.deepEqual(d.secrets.map(s => [s.secret, s.via]), [['p24-app-secrets', 'envFrom'], ['p24-new', 'env'], ['p24-tls', 'volume'], ['p24-proj', 'volume'], ['regcred', 'imagePullSecret']]);
  assert.doesNotMatch(JSON.stringify(d), /not-a-secret|cfg/);
  assert.deepEqual(S.injectionFrom({ items: [{ metadata: { name: 'x', namespace: 'other' }, spec: {} }] }, NS), [], 'other namespaces are ignored');
});

test('policies: Minikube and EKS projects; role, policy and canEditPolicies returned; member 403; validation', async () => {
  for (const eks of [false, true]) {
    const pool = db({ eks }), k = kube({ eks });
    const r = await S.setPolicy(pool, owner, 24, { namespace: NS, name: 'p24-app-secrets', rotationDays: 30, expiresAt: '2026-12-31' }, deps(k));
    assert.equal(r.code, 200, `eks=${eks}`); assert.equal(r.body.cluster, eks ? 'eks' : 'minikube');
    assert.deepEqual([r.body.role, r.body.canEditPolicies, r.body.policy.rotationDays, r.body.policy.expiresAt], ['owner', true, 30, '2026-12-31']);
    if (eks) assert.ok(k.calls.some(c => c.context === 'cloudsentinel-eks' && c.args.includes('secrets')), 'the secret is verified on the EKS cluster');
    assert.equal((await S.setPolicy(pool, owner, 24, { namespace: NS, name: 'missing', rotationDays: 3 }, deps(k))).code, 404);
  }
  const pool = db(), k = kube();
  assert.equal((await S.setPolicy(pool, member, 24, { namespace: NS, name: 'p24-app-secrets', rotationDays: 3 }, deps(k))).code, 403);
  assert.equal((await S.setPolicy(pool, stranger, 24, { namespace: NS, name: 'p24-app-secrets', rotationDays: 3 }, deps(k))).code, 404);
  assert.equal((await S.setPolicy(pool, owner, 24, { namespace: 'cloudsentinel-p-25', name: 'p24-app-secrets', rotationDays: 3 }, deps(k))).code, 400);
  assert.equal((await S.setPolicy(pool, owner, 24, { namespace: NS, name: 'p24-app-secrets', rotationDays: 0 }, deps(k))).code, 400);
  assert.equal((await S.setPolicy(db({ missing: ['secret_policies'] }), owner, 24, { namespace: NS, name: 'p24-app-secrets', rotationDays: 3 }, deps(k))).code, 503);
});

test('type policies: owner / admin set and clear; member 403; validation', async () => {
  const pool = db(), k = kube();
  assert.deepEqual((await S.setTypePolicy(pool, admin, 24, { type: 'Opaque', rotationDays: 45 }, deps(k))).body.rotationDays, 45);
  assert.deepEqual(pool.types.map(t => [t.secret_type, t.rotation_days]), [['Opaque', 45]]);
  assert.equal((await S.setTypePolicy(pool, owner, 24, { type: 'Opaque', rotationDays: null }, deps(k))).code, 200);
  assert.equal(pool.types.length, 0);
  assert.equal((await S.setTypePolicy(pool, member, 24, { type: 'Opaque', rotationDays: 5 }, deps(k))).code, 403);
  assert.equal((await S.setTypePolicy(pool, owner, 24, { type: 'bad type!', rotationDays: 5 }, deps(k))).code, 400);
  assert.equal((await S.setTypePolicy(pool, owner, 24, { type: 'Opaque', rotationDays: 9999 }, deps(k))).code, 400);
});

test('rotate on Minikube: new random values on stdin only, consumers restarted, who/when recorded and audited; value never returned', async () => {
  const pool = db(), k = kube(), events = [];
  const r = await S.rotate(pool, owner, 24, 'p24-app-secrets', {}, deps(k, { log: { logEvent: e => events.push(e) } }));
  assert.equal(r.code, 200);
  assert.deepEqual([r.body.target, r.body.keysRotated, r.body.restarted, r.body.rotatedBy, r.body.rotatedAt], ['kubernetes', 2, ['p24-app'], owner.email, NOW.toISOString()]);
  const patch = k.calls.find(c => c.args[0] === 'patch');
  assert.deepEqual(patch.args, ['patch', 'secret', 'p24-app-secrets', '--type', 'merge', '--patch-file', '/dev/stdin', '-n', NS]);
  const values = Object.values(JSON.parse(patch.input).data).map(v => Buffer.from(v, 'base64').toString());
  assert.deepEqual(Object.keys(JSON.parse(patch.input).data), ['API_KEY', 'DB_PASSWORD']);
  assert.ok(values.every(v => /^[A-Za-z0-9_-]{32}$/.test(v)) && values[0] !== values[1], 'fresh random values');
  const everything = JSON.stringify([r.body, events, pool.rotations, k.calls.map(c => c.args)]);
  for (const v of values) assert.ok(!everything.includes(v), 'a new value never appears in the response, log, database or argv');
  assert.deepEqual(k.calls.filter(c => c.args[0] === 'rollout').map(c => c.args), [['rollout', 'restart', 'deployment/p24-app', '-n', NS]]);
  assert.deepEqual([pool.rotations[0].target, pool.rotations[0].keys, pool.rotations[0].rotated_by, pool.rotations[0].rotated_by_email], ['kubernetes', 2, 5, owner.email]);
  assert.deepEqual(events.map(e => [e.event, e.projectId, e.userId, e.detail.keys]), [['secret_rotated', 24, 5, 2]]);
  assert.ok(k.calls.every(c => c.context === 'minikube' || c.context === null), 'explicit Minikube context');
});

test('rotate refusals: member 403, stranger 404, unknown secret 404, TLS 409, protected project 409, bad name 400, 401 without a session (route)', async () => {
  const pool = db(), k = kube();
  assert.equal((await S.rotate(pool, member, 24, 'p24-app-secrets', {}, deps(k))).code, 403);
  assert.equal((await S.rotate(pool, stranger, 24, 'p24-app-secrets', {}, deps(k))).code, 404);
  assert.equal((await S.rotate(pool, owner, 24, 'nope', {}, deps(k))).code, 404);
  assert.equal((await S.rotate(pool, owner, 24, 'p24-tls', {}, deps(k))).code, 409);
  assert.equal((await S.rotate(pool, owner, 24, 'Bad_Name', {}, deps(k))).code, 400);
  assert.equal((await S.rotate(pool, owner, 24, 'p24-app-secrets', { namespace: 'kube-system' }, deps(k))).code, 400);
  assert.ok(!k.calls.some(c => ['patch', 'annotate', 'rollout'].includes(c.args[0])), 'nothing written on a refusal');
  assert.equal((await S.rotate(pool, owner, 24, 'p24-app-secrets', {}, deps(kube({ fail: 'connection refused' })))).code, 503);
});

test('rotate on EKS with an ExternalSecret: Secrets Manager via the rotation script, forced sync, consumers restarted', async () => {
  const es = { metadata: { name: 'p24-app-secrets' }, spec: { target: { name: 'p24-app-secrets' }, dataFrom: [{ extract: { key: 'cloudsentinel/p-24/app' } }] } };
  const pool = db({ eks: true }), k = kube({ eks: true, externalSecret: es }), scripts = [];
  const r = await S.rotate(pool, owner, 24, 'p24-app-secrets', {}, deps(k, { script: async a => { scripts.push(a); return { code: 0, stdout: 'rotated: cloudsentinel/p-24/app\tv-123-abc\n', stderr: 'API_KEY sha256_12=abc' }; } }));
  assert.equal(r.code, 200);
  assert.deepEqual([r.body.cluster, r.body.target, r.body.versionId, r.body.restarted], ['eks', 'aws-secrets-manager', 'v-123-abc', ['p24-app']]);
  assert.deepEqual(scripts, [['--secret-id', 'cloudsentinel/p-24/app', '--key', 'API_KEY', '--key', 'DB_PASSWORD', '--profile', 'cloudsentinel-dev']]);
  assert.ok(k.calls.some(c => c.context === 'cloudsentinel-eks' && c.args[0] === 'annotate' && /^force-sync=\d+$/.test(c.args[3])));
  assert.ok(!k.calls.some(c => c.args[0] === 'patch'), 'an ESO-managed Secret is not patched directly');
  // RDS-managed password, foreign Secrets Manager id, failing script
  const rds = { ...es, spec: { target: { name: 'p24-app-secrets' }, data: [{ remoteRef: { key: 'arn:aws:secretsmanager:x:secret:rds!db-1' } }] } };
  assert.equal((await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: rds })))).code, 409);
  const foreign = { ...es, spec: { ...es.spec, dataFrom: [{ extract: { key: 'cloudsentinel/p-99/app' } }] } };
  assert.equal((await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: foreign })))).code, 409);
  const bad = await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: es }), { script: async () => ({ code: 1, stdout: '', stderr: 'put-secret-value failed: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd' }) }));
  assert.equal(bad.code, 502); assert.match(bad.body.error, /\[REDACTED\]/);
});

test('rotate: any ExternalSecret under the project\'s own prefix cloudsentinel/p-<id>/ is accepted; keys outside it are refused', async () => {
  const withKey = (key, how = 'dataFrom') => ({ metadata: { name: 'p24-app-secrets' }, spec: { target: { name: 'p24-app-secrets' },
    ...(how === 'dataFrom' ? { dataFrom: [{ extract: { key } }] } : { data: [{ secretKey: 'API_KEY', remoteRef: { key } }] }) } });
  const ok = { code: 0, stdout: 'rotated: x\tv-1\n', stderr: '' };
  for (const [key, how] of [['cloudsentinel/p-24/payments-api', 'dataFrom'], ['cloudsentinel/p-24/team/db_creds', 'data'], ['cloudsentinel/p-24/app', 'data'], ['cloudsentinel/p-24/Worker.v2', 'dataFrom']]) {
    const scripts = [];
    const r = await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: withKey(key, how) }), { script: async a => { scripts.push(a); return ok; } }));
    assert.equal(r.code, 200, key);
    assert.equal(scripts[0][1], key, `${key} is passed to the rotation script unchanged`);
  }
  for (const key of ['cloudsentinel/p-99/app', 'cloudsentinel/p-240/app', 'cloudsentinel/p-2/app', 'cloudsentinel/p-24', 'cloudsentinel/p-24/', 'cloudsentinel/p-24/..', 'cloudsentinel/p-24/../p-99/app',
    'cloudsentinel/p-24/*', 'cloudsentinel/shared', 'other/p-24/app', 'arn:aws:secretsmanager:ap-south-1:123456789012:secret:cloudsentinel/p-24/app-AbCdEf', `cloudsentinel/p-24/${'a/'.repeat(8)}b`, `cloudsentinel/p-24/${'a'.repeat(129)}`]) {
    const scripts = [];
    const r = await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: withKey(key) }), { script: async a => { scripts.push(a); return ok; } }));
    assert.equal(r.code, 409, key);
    assert.match(r.body.error, /does not point to a Secrets Manager secret of this project \(cloudsentinel\/p-24\/\.\.\.\)/, key);
    assert.deepEqual(scripts, [], `${key}: nothing rotated`);
  }
  // Two remote keys (even both inside the prefix) are still refused: one rotation targets exactly one secret.
  const two = { metadata: { name: 'p24-app-secrets' }, spec: { target: { name: 'p24-app-secrets' }, dataFrom: [{ extract: { key: 'cloudsentinel/p-24/a' } }, { extract: { key: 'cloudsentinel/p-24/b' } }] } };
  assert.equal((await S.rotate(db({ eks: true }), owner, 24, 'p24-app-secrets', {}, deps(kube({ eks: true, externalSecret: two })))).code, 409);
});

test('scripts/rotate-secret.sh applies the same prefix rule (dry run, no AWS call)', () => {
  const { spawnSync } = require('node:child_process');
  const script = require('node:path').join(__dirname, '../../scripts/rotate-secret.sh');
  const run = id => spawnSync('bash', [script, '--secret-id', id, '--key', 'API_KEY', '--dry-run'], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  for (const id of ['cloudsentinel/p-24/app', 'cloudsentinel/p-24/payments-api', 'cloudsentinel/p-24/team/db_creds']) {
    const r = run(id);
    assert.equal(r.status, 0, `${id}: ${r.stderr}`); assert.match(r.stdout, /^dry run: would call aws secretsmanager put-secret-value/);
  }
  for (const id of ['cloudsentinel/p-24', 'cloudsentinel/p-24/', 'cloudsentinel/p-24/..', 'cloudsentinel/p-24/*', 'cloudsentinel/shared', 'rds!db-1', `cloudsentinel/p-24/${'a/'.repeat(8)}b`])
    assert.equal(run(id).status, 2, id);
  assert.match(run('cloudsentinel/p-13/app').stderr, /project 13 is protected/);
});

test('writes are limited to the project namespace and the three rotation verbs', () => {
  assert.doesNotThrow(() => S.assertWrite(['rollout', 'restart', 'deployment/app', '-n', NS], NS));
  for (const args of [['delete', 'secret', 'x', '-n', NS], ['rollout', 'restart', 'deployment/app', '-n', 'kube-system'], ['patch', 'secret', 'x', '-p', '{}', '-n', NS], ['annotate', 'externalsecret', 'x', 'evil=1', '-n', NS]])
    assert.throws(() => S.assertWrite(args, NS));
});

test('members: owner adds and removes; member sees the list without emails and cannot change it', async () => {
  const pool = db({ members: [] }), k = kube();
  assert.equal((await S.addMember(pool, owner, 24, { email: 'member@example.test' }, deps(k))).code, 201);
  assert.equal((await S.addMember(pool, owner, 24, { email: 'nobody@example.test' }, deps(k))).code, 404);
  assert.equal((await S.addMember(pool, owner, 24, { email: 'owner@example.test' }, deps(k))).code, 400);
  const seen = await S.members(pool, member, 24, deps(k));
  assert.deepEqual([seen.code, seen.body.role, seen.body.canManageMembers, seen.body.members[0].email], [200, 'member', false, null]);
  assert.equal((await S.addMember(pool, member, 24, { email: 'admin@example.test' }, deps(k))).code, 403);
  assert.equal((await S.removeMember(pool, member, 24, 7, deps(k))).code, 403);
  assert.equal((await S.removeMember(pool, owner, 24, 7, deps(k))).code, 200);
  assert.equal((await S.removeMember(pool, owner, 24, 7, deps(k))).code, 404);
  assert.deepEqual((await S.accessibleProjects(db(), member)).body.projects, [{ id: 24, name: 'shop', role: 'member' }]);
});

test('expiry email: one per secret and date to the owner, never a value; a second run sends nothing', async () => {
  const pool = db({ policies: [{ namespace: NS, secret_name: 'p24-app-secrets', rotation_days: null, expires_at: '2026-12-03', updated_at: NOW }] });
  const mails = [];
  const send = async m => { mails.push(m); return { status: 'SENT' }; };
  assert.deepEqual(await S.expiryEmails({ pool, send, now: NOW, warn: 14 }), [{ projectId: 24, secret: 'p24-app-secrets', expiresAt: '2026-12-03', status: 'SENT' }]);
  assert.equal(mails[0].to, owner.email); assert.match(mails[0].subject, /p24-app-secrets in shop expires soon/); assert.match(mails[0].text, /expires in 4 day/);
  assert.match(mails[0].dedupeKey, /^secret-expiry:24:cloudsentinel-p-24:p24-app-secrets:2026-12-03$/);
  assert.deepEqual(await S.expiryEmails({ pool, send, now: NOW, warn: 14 }), []);
  assert.equal(mails.length, 1);
});

test('routes: 401 without a session; member 403 on every write; another user 404 on every endpoint', async t => {
  const SECRET = 'secrets-route-test-secret-0123456789';
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const pool = db(), k = kube();
  const app = express().use(express.json()).use('/api/secrets', require('../routes/secrets').create({ db: pool, deps: deps(k) }));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const base = `http://127.0.0.1:${s.address().port}/api/secrets`;
  const call = async (method, url, user, body) => { const r = await fetch(base + url, { method, headers: { 'content-type': 'application/json', ...(user ? { authorization: `Bearer ${jwt.sign(user, SECRET)}` } : {}) }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json().catch(() => null), cache: r.headers.get('cache-control') }; };
  const endpoints = [['GET', '/projects/24'], ['PUT', '/projects/24/policies', { namespace: NS, name: 'p24-app-secrets', rotationDays: 3 }], ['PUT', '/projects/24/type-policies', { type: 'Opaque', rotationDays: 3 }],
    ['POST', '/projects/24/p24-app-secrets/rotate', {}], ['GET', '/projects/24/injection'], ['GET', '/projects/24/members'], ['POST', '/projects/24/members', { email: 'admin@example.test' }], ['DELETE', '/projects/24/members/7']];
  for (const [m, u, b] of endpoints) {
    assert.equal((await call(m, u, null, b)).status, 401, `${m} ${u} needs a session`);
    const other = await call(m, u, stranger, b);
    assert.deepEqual([other.status, other.body.error, other.cache], [404, 'Project not found', 'no-store'], `${m} ${u}: another user's project`);
    const asMember = await call(m, u, member, b);
    assert.equal(asMember.status, m === 'GET' ? 200 : 403, `${m} ${u} as member`);
  }
  assert.equal((await call('GET', '/projects', null)).status, 401);
  assert.deepEqual((await call('GET', '/projects', owner)).body.projects, [{ id: 24, name: 'shop', role: 'owner' }]);
  const rotated = await call('POST', '/projects/24/p24-app-secrets/rotate', owner, {});
  assert.equal(rotated.status, 200); assert.equal(rotated.body.target, 'kubernetes');
  assert.ok(!k.calls.some(c => ['patch', 'rollout'].includes(c.args[0]) && c.args.includes('p24-new')));
});
