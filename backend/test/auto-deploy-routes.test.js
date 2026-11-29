'use strict';
// Destroy and ownership through the real HTTP routes (item 3), with a fake database pool and the mocked service.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const { setup, settle } = require('./auto-deploy-fixture');
const { kubeDestroyAdapter, namespaceFor } = require('../services/autoDeploy/kube');

const SECRET = 'route-test-jwt-secret-0123456789';
let fixture;
const pool = {
  async query(sql, params) {
    if (/FROM projects WHERE id=\$1 AND user_id=\$2/.test(sql)) return { rows: fixture.store.projects.filter(p => p.id === params[0] && p.user_id === params[1]) };
    if (/SELECT email FROM users WHERE id=\$1/.test(sql)) return { rows: fixture.store.users.filter(u => u.id === params[0]) };
    throw new Error(`unexpected query in test: ${sql}`);
  },
};
require.cache[path.join(__dirname, '../db.js')] = { id: path.join(__dirname, '../db.js'), filename: path.join(__dirname, '../db.js'), loaded: true, exports: pool };
require('../services/autoDeploy').instance = () => fixture.service;
const router = require('../routes/autoDeploy');

async function server(t, env = {}) {
  const old = { ...process.env };
  Object.assign(process.env, { AUTO_DEPLOY_ENABLED: 'true', JWT_SECRET: SECRET, ADMIN_EMAIL: 'admin@example.org', ...env });
  const app = express(); app.use(express.json()); app.use('/api/auto-deploy', router);
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.close(); process.env = old; });
  const base = `http://127.0.0.1:${s.address().port}/api/auto-deploy`;
  return async (method, url, userId, body) => {
    const r = await fetch(base + url, { method, headers: { 'content-type': 'application/json', ...(userId ? { authorization: `Bearer ${jwt.sign({ id: userId }, SECRET)}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json().catch(() => null) };
  };
}
async function active() {
  fixture = setup();
  fixture.store.users.push({ id: 9, email: 'admin@example.org' });
  await fixture.service.confirm(await fixture.project(29), 3, {});
  await settle(fixture.service);
  fixture.engine.calls.length = 0; fixture.kube.calls.length = 0;
}

test('an owner cannot destroy another user\'s project: 404 and nothing is destroyed', async t => {
  await active();
  const call = await server(t);
  const r = await call('POST', '/29/destroy', 4);
  assert.equal(r.status, 404); assert.equal(r.body.error, 'Project not found');
  assert.equal(fixture.kube.calls.length, 0); assert.equal(fixture.engine.calls.length, 0);
  assert.equal((await fixture.store.currentDeployment(29)).status, 'ACTIVE');
  assert.equal((await call('GET', '/29/status', 4)).status, 404, 'no status either');
  assert.equal((await call('POST', '/29/destroy')).status, 401, 'signed-in session required');
});

test('the owner destroys their own deployment; a second request is a no-op', async t => {
  await active();
  const call = await server(t);
  const r = await call('POST', '/29/destroy', 3);
  assert.equal(r.status, 200); assert.equal(r.body.status, 'DESTROYED');
  assert.deepEqual(fixture.kube.calls, [['removeServices', 'cloudsentinel-p-29'], ['removeNamespace', 'cloudsentinel-p-29']]);
  assert.equal((await fixture.store.currentDeployment(29)).destroy_reason, 'owner');
  assert.deepEqual((await call('POST', '/29/destroy', 3)).body, { status: 'DESTROYED', alreadyDestroyed: true });
});

test('an administrator may destroy any project', async t => {
  await active();
  const call = await server(t);
  const r = await call('POST', '/29/destroy', 9);
  assert.equal(r.status, 200);
  assert.equal((await fixture.store.currentDeployment(29)).destroy_reason, 'admin');
  const notAdmin = await server(t, { ADMIN_EMAIL: '' });
  await active();
  assert.equal((await notAdmin('POST', '/29/destroy', 9)).status, 404, 'without ADMIN_EMAIL nobody is admin');
});

test('the shared cluster and platform cannot be destroyed through these routes', async t => {
  await active();
  const call = await server(t);
  for (const id of ['shared', 'cluster', '0', '-1', '29abc', '..%2F..']) {
    const r = await call('POST', `/${id}/destroy`, 3);
    assert.ok([400, 404].includes(r.status), `${id} -> ${r.status}`);
  }
  assert.equal(fixture.kube.calls.length, 0); assert.equal(fixture.engine.calls.length, 0);
  const paths = router.stack.filter(l => l.route).map(l => l.route.path);
  assert.deepEqual(paths.sort(), ['/:projectId/confirm', '/:projectId/destroy', '/:projectId/status', '/links/describe', '/links/use'].sort());
  // The kube side only ever addresses the project's own namespace, with an explicit context.
  const seen = [];
  const k = kubeDestroyAdapter({ context: 'eks-test', run: async (file, args) => { seen.push(args); return { code: 0, stdout: '', stderr: '' }; } });
  await k.removeServices(namespaceFor(29)); await k.removeNamespace(namespaceFor(29));
  for (const ns of ['kube-system', 'monitoring', 'kyverno', 'default', 'cloudsentinel-p-29 --all-namespaces', '']) {
    await assert.rejects(k.removeServices(ns), /Only project namespaces/); await assert.rejects(k.removeNamespace(ns), /Only project namespaces/);
  }
  assert.ok(seen.every(a => a[0] === '--context' && a[1] === 'eks-test'));
  assert.ok(seen.every(a => a.join(' ').includes('cloudsentinel-p-29')));
  assert.ok(!seen.some(a => /\b(node|nodes|crd|customresourcedefinition|clusterrole|validatingpolic|--all-namespaces|-A)\b/.test(a.join(' '))));
  assert.throws(() => namespaceFor('29'), /Invalid project/);
});

test('emailed destroy link: describe does nothing, POST with the owner session destroys, reuse refused', async t => {
  await active();
  const call = await server(t);
  const mail = fixture.transport.sent.find(m => /started/.test(m.subject));
  const token = decodeURIComponent(/link=([^\s&"]+)/.exec(mail.text)[1]);
  const d = await call('POST', '/links/describe', 3, { token });
  assert.equal(d.status, 200); assert.equal(d.body.action, 'destroy'); assert.equal(d.body.projectId, 29);
  assert.equal(fixture.kube.calls.length, 0, 'describing performs nothing');
  assert.equal((await call('POST', '/links/use', 4, { token })).status, 403, 'another user cannot use it');
  assert.equal(fixture.kube.calls.length, 0);
  const used = await call('POST', '/links/use', 3, { token });
  assert.equal(used.status, 200); assert.equal(used.body.status, 'DESTROYED');
  assert.equal((await call('POST', '/links/use', 3, { token })).status, 410);
});

test('flag off: every route is 404 and nothing runs', async t => {
  await active();
  const call = await server(t, { AUTO_DEPLOY_ENABLED: 'false' });
  for (const [m, u] of [['GET', '/29/status'], ['POST', '/29/confirm'], ['POST', '/29/destroy'], ['POST', '/links/describe'], ['POST', '/links/use']]) {
    const r = await call(m, u, 3, m === 'GET' ? undefined : {});
    assert.equal(r.status, 404); assert.equal(r.body.error, 'Auto deploy is disabled');
  }
  assert.equal(fixture.kube.calls.length, 0); assert.equal(fixture.engine.calls.length, 0);
});

// Signed-link confirmation dialog (Cloud page): every refusal carries a stable code the page maps to plain text.
const { fakeKube } = require('./auto-deploy-fixture');
async function confirmLink(opts = {}) {
  fixture = setup(opts);
  await fixture.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  const mail = fixture.transport.sent.find(m => /confirm/i.test(m.subject) && /link=/.test(m.text));
  return decodeURIComponent(/link=([^\s&"]+)/.exec(mail.text)[1]);
}
const waiting = () => fixture.transport.sent.filter(m => m.to === 'owner@example.org' && /waiting for the shared environment/.test(m.subject));

test('confirm link while the shared EKS environment is down: 409 SHARED_ENV_DOWN, owner emailed once, nothing applied, link still usable', async t => {
  const token = await confirmLink({ kube: fakeKube({ reachable: false }) });
  const call = await server(t);
  fixture.engine.calls.length = 0;
  for (let i = 0; i < 2; i++) {
    const r = await call('POST', '/links/use', 3, { token });
    assert.equal(r.status, 409); assert.equal(r.body.code, 'SHARED_ENV_DOWN'); assert.equal(r.body.error, 'shared EKS environment not running');
  }
  assert.equal(waiting().length, 1, 'the waiting email is sent once');
  assert.match(waiting()[0].text, /waiting until the environment is up/);
  assert.ok(!fixture.engine.calls.some(x => ['confirm', 'plan', 'apply'].includes(x.name)), 'nothing confirmed in the engine, planned or applied');
  assert.equal(await fixture.store.currentDeployment(29), null);
  assert.ok(await fixture.store.confirmation(29), 'the confirmation is kept so a later passing push deploys');
  fixture.service.kube = fakeKube();
  const ok = await call('POST', '/links/use', 3, { token });
  assert.equal(ok.status, 200); assert.equal(ok.body.status, 'DEPLOYING');
  await settle(fixture.service);
});

test('confirm link refusals carry codes: not the owner, run not eligible, cost cap, used link', async t => {
  let token = await confirmLink();
  let call = await server(t);
  const other = await call('POST', '/links/use', 4, { token });
  assert.equal(other.status, 403); assert.equal(other.body.code, 'NOT_OWNER');
  fixture.store.executions.push({ id: 127, project_id: 29, status: 'FAILED', stages_completed: [], failure_reason: 'Blocked: security vulnerability', source_commit: 'x', image_tag: null, promote_result: null });
  const notEligible = await call('POST', '/links/use', 3, { token });
  assert.equal(notEligible.status, 409); assert.equal(notEligible.body.code, 'RUN_NOT_ELIGIBLE');
  fixture.store.executions.pop();
  const used = await call('POST', '/links/use', 3, { token });
  assert.equal(used.status, 200); await settle(fixture.service);
  const again = await call('POST', '/links/use', 3, { token });
  assert.equal(again.status, 410); assert.equal(again.body.code, 'LINK_UNUSABLE');

  token = await confirmLink({ env: { INFRA_MAX_HOURLY_COST: 'abc' } });
  const cap = await call('POST', '/links/use', 3, { token });
  assert.equal(cap.status, 409); assert.equal(cap.body.code, 'COST_CAP');
  assert.equal(await fixture.store.currentDeployment(29), null);
});
