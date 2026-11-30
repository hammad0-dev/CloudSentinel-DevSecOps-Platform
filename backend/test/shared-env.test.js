'use strict';
// Shared EKS environment (services/autoDeploy/sharedEnv.js): created through plan -> plan policy -> cost cap -> apply
// (inside the kill-switch lease) -> platform -> wait; serialized; reused when running; resumable after a failure or
// restart; destroyed when idle. Mocked runner and kube; real ApplyLease on a temporary directory. No Terraform/AWS.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { SharedEnvironment, inspectSharedPlan } = require('../services/autoDeploy/sharedEnv');
const { ApplyLease, killFile } = require('../services/applyLease');

const CREATE = [
  { address: 'module.vpc.aws_vpc.this', type: 'aws_vpc', name: 'cloudsentinel-vpc', actions: ['create'] },
  { address: 'module.eks.aws_eks_cluster.this', type: 'aws_eks_cluster', name: 'cloudsentinel-eks', actions: ['create'] },
  { address: 'data.aws_caller_identity.current', type: 'aws_caller_identity', actions: ['read'] },
];
const DELETE = CREATE.slice(0, 2).map(r => ({ ...r, actions: ['delete'] }));

function make({ reachable = false, cap = 2, runner: over = {}, idle = 30 } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shared-'));
  fs.writeFileSync(killFile(root), 'resting\n');
  let t = Date.parse('2026-11-29T00:00:00Z');
  const clock = { now: () => t, advance: ms => { t += ms; } };
  const kube = { up: reachable, async reachable() { return this.up; } };
  const calls = [];
  const runner = {
    async plan() { calls.push('plan'); return over.plan ? over.plan() : { hash: 'f'.repeat(64), summary: CREATE }; },
    async checks() { calls.push('checks'); if (over.checks) return over.checks(); },
    async apply(hash) { calls.push(['apply', hash, fs.existsSync(killFile(root))]); if (over.apply) return over.apply(); kube.up = true; },
    async platform() { calls.push('platform'); if (over.platform) return over.platform(); },
    async destroyPlan() { calls.push('destroyPlan'); return over.destroyPlan ? over.destroyPlan() : { hash: 'e'.repeat(64), summary: DELETE }; },
    async destroy(hash) { calls.push(['destroy', hash, fs.existsSync(killFile(root))]); kube.up = false; },
  };
  const lease = new ApplyLease({ root, env: {}, log: {} });
  const shared = new SharedEnvironment({ file: path.join(root, 'shared-env', 'state.json'), runner, kube, lease, now: clock.now, sleep: async ms => clock.advance(ms), log: {}, waitTries: 3,
    cfg: { sharedHourlyCost: 0.53, sharedIdleMinutes: idle, maxHourlyCost: cap } });
  return { shared, calls, kube, root, clock, until: new Date(t + 8 * 3600e3).toISOString() };
}

test('plan policy: create-only, allowed resource types, cloudsentinel names; destroy plans delete-only', () => {
  assert.deepEqual(inspectSharedPlan(CREATE, 'create'), []);
  assert.deepEqual(inspectSharedPlan(DELETE, 'delete'), []);
  assert.match(inspectSharedPlan(DELETE, 'create')[0], /delete is not allowed \(create only\)/);
  assert.match(inspectSharedPlan([{ address: 'aws_instance.x', type: 'aws_instance', name: 'cloudsentinel-x', actions: ['create'] }])[0], /resource type aws_instance is not allowed/);
  assert.match(inspectSharedPlan([{ address: 'aws_vpc.x', type: 'aws_vpc', name: 'prod-vpc', actions: ['create'] }])[0], /does not contain cloudsentinel/);
  assert.match(inspectSharedPlan([{ address: 'aws_vpc.x', type: 'aws_vpc', name: 'cloudsentinel', actions: ['delete', 'create'] }])[0], /delete\+create is not allowed/);
  assert.match(inspectSharedPlan(Array.from({ length: 151 }, (_, i) => ({ ...CREATE[0], address: `a${i}` })))[0], /more than 150/);
  assert.deepEqual(inspectSharedPlan(null), ['the plan summary is missing']);
});

test('not running: plan, policy, apply inside the kill-switch lease, platform, wait -> READY; status "creating" while it runs', async () => {
  const s = make();
  let seenDuring = null;
  s.shared.runner.platform = async () => { s.calls.push('platform'); seenDuring = await s.shared.status(); };
  const r = await s.shared.ensure({ until: s.until, onCreating: async () => s.calls.push('onCreating') });
  assert.deepEqual(r, { reused: false, created: true });
  assert.deepEqual(s.calls, ['onCreating', 'plan', 'checks', ['apply', 'f'.repeat(64), false], 'platform']);
  assert.equal(seenDuring.status, 'creating'); assert.equal(seenDuring.phase, 'platform');
  assert.equal(fs.existsSync(killFile(s.root)), true, 'kill switch restored after the apply');
  const st = await s.shared.status();
  assert.deepEqual([st.status, st.state, st.createdByAutoDeploy], ['running', 'READY', true]);
  assert.equal(st.expiresAt, new Date(Date.parse(s.until) + 30 * 60e3).toISOString(), 'kept until the deployment expires + the idle time');
});

test('running: reused, nothing planned; one CloudSentinel did not create is EXTERNAL and never destroyed', async () => {
  const s = make({ reachable: true });
  assert.deepEqual(await s.shared.ensure({ until: s.until }), { reused: true });
  assert.deepEqual(s.calls, []);
  const st = await s.shared.status();
  assert.deepEqual([st.status, st.state, st.createdByAutoDeploy], ['running', 'EXTERNAL', false]);
  s.clock.advance(48 * 3600e3);
  assert.equal(await s.shared.sweep({ open: 0 }), null);
  assert.ok(!s.calls.includes('destroyPlan'));
});

test('serialized: two deployments needing it at once create it once', async () => {
  const s = make();
  const [a, b] = await Promise.all([s.shared.ensure({ until: s.until }), s.shared.ensure({ until: s.until })]);
  assert.deepEqual([a.created, b.reused], [true, true]);
  assert.equal(s.calls.filter(c => c === 'plan').length, 1);
});

test('cost cap: refused before anything is planned', async () => {
  const s = make({ cap: 0.5 });
  await assert.rejects(s.shared.ensure({ until: s.until }), e => e.code === 'COST_CAP' && /USD 0\.530 per hour, over the cap/.test(e.message));
  assert.deepEqual(s.calls, []);
  const invalid = make({ cap: null });
  await assert.rejects(invalid.shared.ensure({ until: invalid.until }), e => e.code === 'COST_CAP');
});

test('a plan that is not create-only is refused by policy; nothing applied', async () => {
  const s = make({ runner: { plan: () => ({ hash: 'f'.repeat(64), summary: [...CREATE, { address: 'aws_vpc.old', type: 'aws_vpc', name: 'cloudsentinel-old', actions: ['delete'] }] }) } });
  await assert.rejects(s.shared.ensure({ until: s.until }), e => e.code === 'SHARED_ENV_FAILED' && /\(checks\): the shared environment plan was refused by policy/.test(e.message));
  assert.ok(!s.calls.some(c => Array.isArray(c) && c[0] === 'apply'));
  assert.equal((await s.shared.status()).status, 'failed');
});

test('partial failure is resumable: a failed platform step continues there; a failed apply plans again', async () => {
  let platformFails = true;
  const s = make({ runner: { platform: () => { if (platformFails) throw Object.assign(new Error('helm timed out'), { safe: true }); } } });
  await assert.rejects(s.shared.ensure({ until: s.until }), /\(platform\): helm timed out\. The next attempt continues from there/);
  const failed = await s.shared.status();
  assert.deepEqual([failed.status, failed.phase], ['failed', 'platform']);
  assert.equal(fs.existsSync(killFile(s.root)), true);
  platformFails = false; s.calls.length = 0;
  assert.equal((await s.shared.ensure({ until: s.until })).created, true);
  assert.deepEqual(s.calls, ['platform'], 'no second plan or apply');

  let applyFails = true;
  const a = make({ runner: { apply: () => { if (applyFails) throw Object.assign(new Error('NAT gateway quota'), { safe: true }); a.kube.up = true; } } });
  await assert.rejects(a.shared.ensure({ until: a.until }), /\(apply\): NAT gateway quota/);
  assert.equal(fs.existsSync(killFile(a.root)), true, 'kill switch restored after the failed apply');
  applyFails = false; a.calls.length = 0;
  await a.shared.ensure({ until: a.until });
  assert.deepEqual(a.calls.map(c => (Array.isArray(c) ? c[0] : c)), ['plan', 'checks', 'apply', 'platform'], 'plans and checks again (Terraform plans only what is missing)');
});

test('a restart during the creation is resumed at its phase', async () => {
  const s = make();
  s.shared.write({ status: 'CREATING', phase: 'platform', createdBy: 'auto', createdAt: '2026-11-29T00:00:00.000Z' });
  s.shared.recover();
  assert.deepEqual([(await s.shared.status()).state, (await s.shared.status()).phase], ['FAILED', 'platform']);
  s.kube.up = true; // the cluster exists, the platform was not finished
  await s.shared.ensure({ until: s.until });
  assert.deepEqual(s.calls, ['platform']);
  assert.equal((await s.shared.status()).state, 'READY');
});

test('the API does not answer after the platform step: failed at wait, resumable', async () => {
  const s = make({ runner: { apply: () => {} } }); // apply "succeeds" but the cluster never answers
  await assert.rejects(s.shared.ensure({ until: s.until }), /\(wait\): .*API did not answer/);
  assert.equal((await s.shared.status()).phase, 'wait');
});

test('TTL: destroyed when no deployment uses it for the idle time (delete-only plan, inside the lease); kept while one is open', async () => {
  const s = make();
  await s.shared.ensure({ until: s.until });
  s.clock.advance(10 * 60e3);
  assert.equal(await s.shared.sweep({ open: 1 }), null);
  s.clock.advance(20 * 60e3);
  assert.equal(await s.shared.sweep({ open: 0 }), null, 'idle for 0 minutes since the last use');
  s.clock.advance(31 * 60e3);
  assert.deepEqual(await s.shared.sweep({ open: 0 }), { destroyed: true });
  assert.deepEqual(s.calls.slice(-2), ['destroyPlan', ['destroy', 'e'.repeat(64), false]]);
  assert.equal(fs.existsSync(killFile(s.root)), true);
  const st = await s.shared.status();
  assert.deepEqual([st.status, st.createdByAutoDeploy], ['not running', false]);
});

test('a destroy plan that would create or change anything is refused and retried later', async () => {
  const s = make({ runner: { destroyPlan: () => ({ hash: 'e'.repeat(64), summary: CREATE }) } });
  await s.shared.ensure({ until: s.until });
  s.clock.advance(40 * 60e3);
  const r = await s.shared.sweep({ open: 0 });
  assert.equal(r.destroyed, false); assert.match(r.error, /destroy plan was refused by policy/);
  assert.ok(!s.calls.some(c => Array.isArray(c) && c[0] === 'destroy'));
  assert.deepEqual([(await s.shared.status()).state, (await s.shared.status()).phase], ['FAILED', 'destroy']);
});
