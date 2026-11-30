'use strict';
// Auto deploy end to end with the shared EKS environment (Option A), the kill-switch lease and the live URL health:
// a confirmed project whose run passes every gate while no shared environment runs gets one created first, then is
// deployed. Real SharedEnvironment + ApplyLease on a temporary directory; mocked runner, engine, kube, mail, store.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { setup, settle, fakeEngine, fakeKube, sentTo, LIVE_URL, COMMIT, PASSED_STAGES, CLASSIFICATION } = require('./auto-deploy-fixture');
const { SharedEnvironment } = require('../services/autoDeploy/sharedEnv');
const { ApplyLease, killFile, journalFile } = require('../services/applyLease');
const { applyGate } = require('../services/eksWorkloadEngine');
const { architectureKey } = require('../services/autoDeploy/service');
const { templates } = require('../services/autoDeploy/emails');

const OWNER = 'owner@example.org', ADMIN = 'admin@example.org';
const run = (id, extra = {}) => ({ id, project_id: 29, status: 'COMPLETED', stages_completed: PASSED_STAGES, failure_reason: null, source_commit: COMMIT, image_tag: `cloudsentinel/p-29:${id}`, promote_result: null, ...extra });

// opts: { cap, up, runner: {...overrides}, leaseEnv, engine, probe, env }
function world(opts = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ad-shared-'));
  fs.writeFileSync(killFile(root), 'resting\n');
  const kube = fakeKube({ liveUrl: opts.liveUrl === undefined ? LIVE_URL : opts.liveUrl });
  kube.up = opts.up ?? false;
  kube.reachable = async () => kube.up;
  const engine = opts.engine || fakeEngine();
  // The fake engine applies only when the REAL gate (INFRA_APPLY_ENABLED + kill switch, scoped by the lease) is open.
  const seen = [];
  for (const name of ['apply', 'destroy']) {
    const orig = engine[name].bind(engine);
    engine[name] = async (...a) => { const g = applyGate(root); seen.push({ name, gate: g.enabled, killFile: fs.existsSync(killFile(root)) }); engine.gateState = g; return orig(...a); };
  }
  const runnerCalls = [];
  const runner = {
    async plan() { runnerCalls.push('plan'); return { hash: 'f'.repeat(64), summary: [{ address: 'aws_eks_cluster.this', type: 'aws_eks_cluster', name: 'cloudsentinel-eks', actions: ['create'] }] }; },
    async checks() { runnerCalls.push('checks'); },
    async apply() { runnerCalls.push('apply'); seen.push({ name: 'shared-apply', gate: applyGate(root).enabled, killFile: fs.existsSync(killFile(root)) }); if (opts.runner?.apply) return opts.runner.apply(kube); kube.up = true; },
    async platform() { runnerCalls.push('platform'); if (opts.runner?.platform) return opts.runner.platform(); },
    async destroyPlan() { runnerCalls.push('destroyPlan'); return { hash: 'e'.repeat(64), summary: [{ address: 'aws_eks_cluster.this', type: 'aws_eks_cluster', name: 'cloudsentinel-eks', actions: ['delete'] }] }; },
    async destroy() { runnerCalls.push('destroy'); kube.up = false; },
  };
  const env = { INFRA_MAX_HOURLY_COST: String(opts.cap ?? '2'), PROMOTE_HEALTH_PATH: '/health', AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS: '60', ...(opts.env || {}) };
  const probes = [];
  const f = setup({
    env, engine, kube, executions: opts.executions,
    deps: ({ cfg, clock }) => {
      const lease = new ApplyLease({ root, env: opts.leaseEnv || {}, log: { error() {} }, now: clock.now });
      const shared = new SharedEnvironment({ file: path.join(root, 'shared-env', 'state.json'), runner, kube, lease, now: clock.now, sleep: async ms => clock.advance(ms), log: {}, waitTries: 3,
        cfg: { sharedHourlyCost: cfg.sharedHourlyCost, sharedIdleMinutes: cfg.sharedIdleMinutes, maxHourlyCost: cfg.maxHourlyCost } });
      return { lease, shared, probe: async url => { probes.push(url); return opts.probe ? opts.probe(url) : { ok: true, detail: 'HTTP 200' }; } };
    },
  });
  f.store.saveConfirmation({ projectId: 29, userId: 3, architecture: 'one-tier', architectureKey: architectureKey(CLASSIFICATION) });
  return { ...f, root, kube, seen, runnerCalls, probes };
}
const subjects = f => sentTo(f.transport, OWNER).map(m => m.subject);

test('Option A: no shared environment running -> created (plan, policy, apply, platform), then the project is deployed', async () => {
  const w = world({ executions: [run(126)] });
  let during = null;
  w.service.shared.runner.platform = async () => { w.runnerCalls.push('platform'); during = await w.service.status(await w.project(29)); };
  const r = await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  assert.deepEqual([r.started, r.sharedCreating], [true, true]);
  await settle(w.service);
  assert.deepEqual(w.runnerCalls, ['plan', 'checks', 'apply', 'platform']);
  assert.equal(during.sharedEnvironment.status, 'creating', 'status API: shared environment: creating');
  assert.equal(during.deployment.sharedEnv, 'creating');
  const d = await w.store.currentDeployment(29);
  assert.deepEqual([d.status, d.shared_env], ['ACTIVE', 'created']);
  const st = await w.service.status(await w.project(29));
  assert.equal(st.sharedEnvironment.status, 'running'); assert.equal(st.sharedEnvironment.createdByAutoDeploy, true);
  // emails: pipeline status line, the "creating" email, the started email with the shared environment and its cost
  const mails = sentTo(w.transport, OWNER);
  assert.match(mails.find(m => /pipeline run 126/.test(m.subject)).text, /shared environment: creating \(about 20 to 30 minutes\), then the app is deployed/);
  assert.match(mails.find(m => /shared environment: creating for project "demo"/.test(m.subject)).text, /about USD 0\.530 per hour while it runs/);
  const started = mails.find(m => /deployment of project "demo" \(#29\) started/.test(m.subject)).text;
  assert.match(started, /Shared environment: created for this deployment/);
  assert.match(started, /plus about USD 0\.530 per hour for the shared environment/);
  // the second project deploy reuses it: nothing is planned again
  w.runnerCalls.length = 0;
  assert.equal((await w.service.shared.ensure({ until: d.expires_at })).reused, true);
  assert.deepEqual(w.runnerCalls, []);
});

test('kill switch: lifted only inside the automatic applies (shared and project), restored after each; never left enabled', async () => {
  const w = world({ executions: [run(126)] });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  assert.deepEqual(w.seen.map(s => [s.name, s.gate, s.killFile]), [['shared-apply', true, false], ['apply', true, false]]);
  assert.equal(fs.existsSync(killFile(w.root)), true); assert.equal(fs.existsSync(journalFile(w.root)), false);
  assert.equal(applyGate(w.root).enabled, false, 'resting state after the deployment');
  assert.equal(process.env.INFRA_APPLY_ENABLED, undefined);
  // destroy also runs inside a lease and restores the switch
  await w.service.destroy(await w.project(29), { by: 'owner', actorId: 3 });
  assert.deepEqual(w.seen.at(-1), { name: 'destroy', gate: true, killFile: false });
  assert.equal(fs.existsSync(killFile(w.root)), true);
});

test('kill switch: an apply failure restores it (and the recovery destroy runs inside its own lease)', async () => {
  const w = world({ executions: [run(126)], engine: fakeEngine({ failApply: true }) });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  assert.equal((await w.store.currentDeployment(29)).status, 'DESTROYED', 'recovery destroy ran');
  assert.deepEqual(w.seen.filter(s => s.name !== 'shared-apply').map(s => [s.name, s.gate, s.killFile]), [['apply', true, false], ['destroy', true, false]]);
  assert.equal(fs.existsSync(killFile(w.root)), true); assert.equal(applyGate(w.root).enabled, false);
});

test('kill switch: the operator hard stop INFRA_KILL_SWITCH=on is never lifted; nothing is created', async () => {
  const w = world({ executions: [run(126)], leaseEnv: { INFRA_KILL_SWITCH: 'on' } });
  const r = await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  assert.match(r.skipped, /Automatic deployment is disabled by the operator \(Kill switch INFRA_KILL_SWITCH=on/);
  assert.deepEqual(w.runnerCalls, []); assert.equal(w.seen.length, 0);
  assert.equal((await w.service.status(await w.project(29))).operatorReady, false);
});

test('kill switch: a crash during a lease is restored at startup, before anything else', async () => {
  const w = world();
  fs.writeFileSync(journalFile(w.root), JSON.stringify({ label: 'apply' })); fs.rmSync(killFile(w.root));
  const fresh = w.restart();
  const out = fresh.recoverAtStartup();
  assert.equal(out.lease.restored, true);
  assert.equal(fs.existsSync(killFile(w.root)), true); assert.equal(fs.existsSync(journalFile(w.root)), false);
  fs.rmSync(killFile(w.root));
  fresh.recoverAtStartup();
  assert.equal(fs.existsSync(killFile(w.root)), true, 'resting state (file present) created at startup');
});

test('cost cap: the shared environment counts; over the cap nothing is created or applied', async () => {
  const w = world({ executions: [run(126)], cap: '0.5' });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  const d = await w.store.currentDeployment(29);
  assert.equal(d.status, 'REFUSED'); assert.match(d.last_error, /shared EKS environment costs about USD 0\.530 per hour, over the cap/);
  assert.deepEqual(w.runnerCalls, []); assert.equal(w.seen.length, 0);
  assert.ok(subjects(w).some(s => /was not started/.test(s)));
});

test('cost cap: a running environment created here is added to the project estimate', async () => {
  const w = world({ executions: [run(126)], cap: '0.55' }); // shared 0.530 + project 0.034 > 0.55 > 0.530
  w.service.shared.write({ status: 'READY', createdBy: 'auto', readyAt: '2026-11-29T00:00:00.000Z' });
  w.kube.up = true;
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  const d = await w.store.currentDeployment(29);
  assert.equal(d.status, 'REFUSED'); assert.match(d.last_error, /over the cap of USD 0\.550/);
  assert.equal(w.seen.length, 0, 'nothing applied');
});

test('partial failure: the deployment is refused, the admin is told, the next passing run resumes and deploys', async () => {
  let fail = true;
  const w = world({ executions: [run(126)], runner: { platform: () => { if (fail) throw Object.assign(new Error('helm install timed out'), { safe: true }); } } });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  const d = await w.store.currentDeployment(29);
  assert.equal(d.status, 'REFUSED'); assert.match(d.last_error, /could not be created \(platform\): helm install timed out/);
  assert.ok(sentTo(w.transport, ADMIN).some(m => /shared EKS environment: action needed/.test(m.subject)));
  assert.equal(fs.existsSync(killFile(w.root)), true);
  assert.equal((await w.service.status(await w.project(29))).sharedEnvironment.status, 'failed');
  fail = false; w.runnerCalls.length = 0;
  w.store.executions.push(run(127));
  await w.service.onPipelineFinished({ projectId: 29, executionId: 127 });
  await settle(w.service);
  assert.deepEqual(w.runnerCalls, ['platform'], 'continues at the failed step');
  assert.equal((await w.store.currentDeployment(29)).status, 'ACTIVE');
});

test('a backend restart during the shared environment creation resumes the deployment', async () => {
  const w = world({ executions: [run(126)] });
  let hang; const stuck = new Promise(r => { hang = r; });
  w.service.shared.runner.platform = async () => { w.runnerCalls.push('platform'); await stuck; };
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await new Promise(r => setTimeout(r, 20));
  assert.equal((await w.store.currentDeployment(29)).shared_env, 'creating');
  // the process dies here; a new one starts
  const fresh = w.restart();
  fresh.shared.runner.platform = async () => { w.runnerCalls.push('platform (resumed)'); };
  fresh.recoverAtStartup();
  assert.equal((await fresh.shared.status()).state, 'FAILED');
  w.kube.up = true;
  await fresh.sweep();
  await settle(fresh);
  assert.ok(w.runnerCalls.includes('platform (resumed)'));
  assert.equal((await w.store.currentDeployment(29)).status, 'ACTIVE');
  hang();
});

test('live URL: "pending" (never empty) until the load balancer has an address, then stored with its health', async () => {
  const w = world({ up: true, liveUrl: null, executions: [run(126)], env: { AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS: '0' } });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  let st = (await w.service.status(await w.project(29))).deployment;
  assert.deepEqual([st.status, st.liveUrl, st.liveUrlStatus], ['ACTIVE', null, 'pending']);
  assert.deepEqual([st.health.status, st.health.detail], ['pending', 'waiting for the load balancer address']);
  // the address arrives; the next sweep watches again, stores it and checks health
  w.service.kube = fakeKube();
  await w.service.sweep(); await settle(w.service);
  st = (await w.service.status(await w.project(29))).deployment;
  assert.deepEqual([st.liveUrl, st.liveUrlStatus, st.health.status, st.health.detail], [LIVE_URL, 'ready', 'healthy', 'HTTP 200']);
  assert.ok(st.health.checkedAt);
  assert.deepEqual(w.probes, [`${LIVE_URL}/health`]);
  const ready = sentTo(w.transport, OWNER).find(m => /is live$/.test(m.subject));
  assert.match(ready.text, new RegExp(`public URL \\(load balancer\\) is:\\n${LIVE_URL.replace(/\./g, '\\.')}`));
  assert.match(ready.text, /Health check \(GET \/health\): healthy \(HTTP 200\)\./);
});

test('live URL: an unhealthy app is reported as such in the API and the ready email', async () => {
  const w = world({ up: true, executions: [run(126)], probe: () => ({ ok: false, detail: 'HTTP 503' }) });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  const st = (await w.service.status(await w.project(29))).deployment;
  assert.deepEqual([st.health.status, st.health.detail], ['unhealthy', 'HTTP 503']);
  assert.match(sentTo(w.transport, OWNER).find(m => /is live$/.test(m.subject)).text, /Health check \(GET \/health\): not healthy yet \(HTTP 503\)\. A new load balancer can need a few more minutes/);
  assert.equal(templates.deploymentReady({ project: { id: 1, name: 'x' }, liveUrl: LIVE_URL, health: { ok: false, detail: 'https://leak.example/x timeout' }, expiresAt: new Date(), destroyLink: 'l', cloudUrl: 'c' }).text.includes('https://leak'), true, 'template prints what the service passes');
  assert.doesNotMatch((await w.service.checkHealth(LIVE_URL)).detail, /https?:\/\//, 'the service strips URLs from health details');
});

test('TTL: after the last deployment is destroyed, the idle shared environment created here is destroyed', async () => {
  const w = world({ executions: [run(126)] });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  await w.service.destroy(await w.project(29), { by: 'owner', actorId: 3 });
  w.runnerCalls.length = 0;
  await w.service.sweep();
  assert.deepEqual(w.runnerCalls, [], 'not idle long enough yet');
  w.clock.advance(31 * 60e3);
  await w.service.sweep();
  assert.deepEqual(w.runnerCalls, ['destroyPlan', 'destroy']);
  assert.equal((await w.service.shared.status()).status, 'not running');
  assert.equal(fs.existsSync(killFile(w.root)), true);
});
