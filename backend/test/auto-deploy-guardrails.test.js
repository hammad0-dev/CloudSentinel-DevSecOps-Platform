'use strict';
// Guardrails (item 2): auto-destroy timer + warning, re-arm after restart, idempotent destroy, failure -> recovery
// destroy, limits, idle-environment admin email. Mocked Terraform, kube and mail transport.
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup, settle, fakeEngine, fakeKube, sentTo, PASSED_STAGES, COMMIT } = require('./auto-deploy-fixture');

const H = 3600e3;
async function deployed(opts) {
  const f = setup(opts);
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).status, 'ACTIVE');
  f.engine.calls.length = 0; f.kube.calls.length = 0;
  return f;
}

test('30 minutes before expiry the owner is warned once; at expiry the deployment is destroyed in order', async () => {
  const f = await deployed();
  f.clock.advance(3 * H + 29 * 60e3);
  await f.service.sweep();
  assert.equal(sentTo(f.transport, 'owner@example.org').filter(m => /in 30 minutes/.test(m.subject)).length, 0, 'not yet');
  f.clock.advance(2 * 60e3);
  await f.service.sweep(); await f.service.sweep();
  const warnings = sentTo(f.transport, 'owner@example.org').filter(m => /in 30 minutes/.test(m.subject));
  assert.equal(warnings.length, 1, 'one warning');
  assert.match(warnings[0].text, /2026-11-29 04:00 UTC \(09:00 Asia\/Karachi\)/);
  assert.match(warnings[0].text, /link=ad1\./);
  f.clock.advance(30 * 60e3);
  await f.service.sweep();
  assert.deepEqual(f.kube.calls, [['removeServices', 'cloudsentinel-p-29'], ['removeNamespace', 'cloudsentinel-p-29']], 'Service (load balancer) first, then the namespace');
  assert.deepEqual(f.engine.calls.map(c => c.name), ['destroyPlan', 'approve', 'destroy']);
  assert.equal(f.engine.calls[1].args[2].kind, 'destroy');
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'DESTROYED'); assert.equal(d.destroy_reason, 'ttl');
  assert.ok(sentTo(f.transport, 'owner@example.org').some(m => /destroyed/.test(m.subject) && /auto-destroy timer expired/.test(m.text)));
});

test('timers are re-armed after a restart (state lives in the database)', async () => {
  const f = await deployed();
  const afterRestart = f.restart();           // new process: no in-memory timer or job
  f.clock.advance(4 * H + 1);
  await afterRestart.sweep();
  assert.equal((await f.store.currentDeployment(29)).status, 'DESTROYED');
  assert.ok(f.engine.calls.some(c => c.name === 'destroy'));
});

test('a destroy interrupted by a restart is completed by the next process (idempotent)', async () => {
  const f = await deployed();
  const d = await f.store.currentDeployment(29);
  await f.store.updateDeployment(d.id, { status: 'DESTROYING', destroy_reason: 'owner' });
  await f.restart().sweep();
  const after = await f.store.currentDeployment(29);
  assert.equal(after.status, 'DESTROYED'); assert.equal(after.destroy_reason, 'owner');
});

test('DEPLOYING after a restart: applied -> ACTIVE; nothing applied -> REFUSED', async () => {
  const f = await deployed();
  const d = await f.store.currentDeployment(29);
  await f.store.updateDeployment(d.id, { status: 'DEPLOYING' });
  await f.restart().sweep();
  assert.equal((await f.store.currentDeployment(29)).status, 'ACTIVE');
  const g = setup();
  const created = await g.store.createDeployment({ projectId: 29, userId: 3, architecture: 'one-tier', sourceExecutionId: 126, expiresAt: new Date(g.clock.now() + 4 * H).toISOString(), maxActive: 1, maxPerUser: 1 });
  assert.ok(created.ok);
  await g.restart().sweep();
  assert.equal((await g.store.currentDeployment(29)).status, 'REFUSED');
});

test('destroy is idempotent and concurrent requests are joined', async () => {
  const f = await deployed();
  const p = await f.project(29);
  const [a, b] = await Promise.all([f.service.destroy(p, { by: 'owner', actorId: 3 }), f.service.destroy(p, { by: 'owner', actorId: 3 })]);
  assert.deepEqual(a, { status: 'DESTROYED' }); assert.deepEqual(b, { status: 'DESTROYED' });
  assert.equal(f.engine.calls.filter(c => c.name === 'destroy').length, 1);
  assert.deepEqual(await f.service.destroy(p, { by: 'owner', actorId: 3 }), { status: 'DESTROYED', alreadyDestroyed: true });
  assert.equal(f.engine.calls.filter(c => c.name === 'destroy').length, 1, 'nothing done the second time');
});

test('a failed destroy emails the owner and the admin; the rest is not destroyed while a load balancer remains', async () => {
  const f = await deployed({ kube: fakeKube({ failServices: true }) });
  await assert.rejects(f.service.destroy(await f.project(29), { by: 'owner', actorId: 3 }), e => e.status === 502 && /load balancer is not gone/.test(e.message));
  assert.ok(!f.engine.calls.some(c => c.name === 'destroyPlan'), 'engine destroy not attempted');
  assert.equal((await f.store.currentDeployment(29)).status, 'DESTROY_FAILED');
  assert.ok(sentTo(f.transport, 'owner@example.org').some(m => /FAILED/.test(m.subject)));
  assert.ok(sentTo(f.transport, 'admin@example.org').some(m => /FAILED/.test(m.subject)));
  const g = await deployed({ engine: fakeEngine({ failDestroy: true }) });
  await assert.rejects(g.service.destroy(await g.project(29), { by: 'ttl' }), /Destroy failed/);
  assert.ok(sentTo(g.transport, 'admin@example.org').some(m => /FAILED/.test(m.subject)));
});

test('the kill switch also blocks automatic destroys (operator-level), and that is reported', async () => {
  const f = await deployed();
  f.engine.gateState = { enabled: false, reasons: ['Kill switch file present'] };
  await assert.rejects(f.service.destroy(await f.project(29), { by: 'ttl' }), /Kill switch file present/);
  assert.equal((await f.store.currentDeployment(29)).status, 'DESTROY_FAILED');
});

test('apply failure runs the existing recovery destroy and emails the owner', async () => {
  const f = setup({ engine: fakeEngine({ failApply: true }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.deepEqual(f.engine.calls.map(c => c.name).slice(-4), ['apply', 'destroyPlan', 'approve', 'destroy']);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'DESTROYED'); assert.equal(d.destroy_reason, 'recovery');
  const mail = sentTo(f.transport, 'owner@example.org').find(m => /deployment of .* failed/.test(m.subject));
  assert.match(mail.text, /destroyed automatically \(recovery destroy\)/);
  assert.equal(sentTo(f.transport, 'admin@example.org').length, 0, 'admin only when recovery fails');
  assert.equal(f.promotes.length, 0);
});

test('apply failure whose recovery also fails: DESTROY_FAILED, owner and admin emailed', async () => {
  const f = setup({ engine: fakeEngine({ failApply: true, failDestroy: true }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).status, 'DESTROY_FAILED');
  assert.ok(sentTo(f.transport, 'owner@example.org').some(m => /did not complete/.test(m.text)));
  assert.ok(sentTo(f.transport, 'admin@example.org').some(m => /did not complete/.test(m.text)));
});

test('one active deployment at a time and a per-user limit', async () => {
  const projects = [29, 30, 31].map(id => ({ id, user_id: id === 30 ? 4 : 3, name: `p${id}`, promote_target: 'eks', promote_approval: 'auto_after_gates' }));
  const executions = [29, 30, 31].map(id => ({ id: 100 + id, project_id: id, status: 'COMPLETED', stages_completed: PASSED_STAGES, source_commit: COMMIT, image_tag: 'x' }));
  const f = setup({ projects, executions });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  await assert.rejects(f.service.confirm(await f.project(30), 4, {}), /shared cluster already runs 1 deployment/);
  await assert.rejects(f.service.confirm(await f.project(31), 3, {}), /You already have 1 active deployment/);
  const g = setup({ projects, executions, env: { AUTO_DEPLOY_MAX_ACTIVE: '3', AUTO_DEPLOY_MAX_PER_USER: '1' } });
  await g.service.confirm(await g.project(29), 3, {}); await settle(g.service, 29);
  await g.service.confirm(await g.project(30), 4, {}); await settle(g.service, 30);
  await assert.rejects(g.service.confirm(await g.project(31), 3, {}), /limit is 1/);
});

test('admin is emailed once when the shared environment has had no deployment for 2 hours', async () => {
  const f = setup();
  f.service.bootTime = f.clock.now();
  f.clock.advance(H);
  await f.service.sweep();
  assert.equal(sentTo(f.transport, 'admin@example.org').length, 0);
  f.clock.advance(H);
  await f.service.sweep(); await f.service.sweep();
  const idle = sentTo(f.transport, 'admin@example.org').filter(m => /idle/.test(m.subject));
  assert.equal(idle.length, 1);
  assert.doesNotMatch(idle[0].text, /[0-9]{12}|arn:aws|amazonaws\.com/);
  const down = setup({ kube: fakeKube({ reachable: false }) });
  down.service.bootTime = down.clock.now(); down.clock.advance(3 * H);
  await down.service.sweep();
  assert.equal(sentTo(down.transport, 'admin@example.org').length, 0, 'no email when the shared environment is not running');
});
