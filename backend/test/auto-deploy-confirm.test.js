'use strict';
// Auto mode (item 1): confirm -> plan -> checks -> system approval -> apply -> promote, with mocked Terraform.
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup, settle, fakeEngine, sentTo, HASH, IMAGE } = require('./auto-deploy-fixture');
const P = require('../services/promoteStage');

const status = s => e => e.safe && e.status === s;

test('happy path: owner confirms -> plan, cost cap, recorded system approval of the exact hash, apply, promote', async () => {
  const f = setup();
  const r = await f.service.confirm(await f.project(29), 3, {});
  assert.equal(r.status, 'DEPLOYING');
  await settle(f.service);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'ACTIVE');
  assert.equal(d.plan_hash, HASH);
  assert.equal(d.expires_at, '2026-11-29T04:00:00.000Z', 'auto-destroy 4 hours after confirmation');
  assert.ok(d.estimated_hourly_cost > 0 && d.estimated_hourly_cost <= 0.5);
  assert.deepEqual(f.engine.calls.map(c => c.name), ['analyze', 'confirm', 'plan', 'approve', 'apply']);
  const approve = f.engine.calls.find(c => c.name === 'approve').args[2];
  assert.equal(approve.hash, HASH);
  assert.match(approve.approvedBy, /^owner confirmed architecture and gates passed \(execution 126\)$/);
  const auto = f.engine.audit.find(a => a.action === 'auto-approve');
  assert.equal(auto.planHash, HASH); assert.equal(auto.reason, 'owner confirmed architecture + gates passed'); assert.equal(auto.executionId, 126);
  assert.deepEqual(f.promotes, [{ projectId: 29, executionId: 126, localImageId: IMAGE }]);
  const started = sentTo(f.transport, 'owner@example.org').find(m => /deployment of .* started/.test(m.subject));
  assert.ok(started, 'email (b) sent');
  assert.match(started.text, /Destroy my deployment: http:\/\/localhost:5173\/cloud\?project=29&link=ad1\./);
  assert.doesNotMatch(started.text + started.html, /ghp_|github_token/);
});

test('confirm is refused when the latest run did not pass every gate; nothing is planned', async () => {
  for (const run of [
    { status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency', failure_reason: 'Dependency gate blocked: 2 HIGH with a fix' },
    { status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy' },
    { status: 'RUNNING', stages_completed: 'SAST' },
  ]) {
    const f = setup({ executions: [{ id: 126, project_id: 29, source_commit: null, image_tag: null, promote_result: null, failure_reason: null, ...run }] });
    await assert.rejects(f.service.confirm(await f.project(29), 3, {}), e => e.status === 409 && /Cannot confirm: the latest pipeline run \(#126\)/.test(e.message));
    assert.equal(f.engine.calls.length, 0);
    assert.equal(await f.store.currentDeployment(29), null);
  }
  const none = setup({ executions: [] });
  await assert.rejects(none.service.confirm(await none.project(29), 3, {}), /no pipeline run yet/);
});

test('an older passing run does not make a newer failed run confirmable', async () => {
  const f = setup({ executions: [
    { id: 125, project_id: 29, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST', source_commit: 'c'.repeat(40), image_tag: 'x' },
    { id: 127, project_id: 29, status: 'STAGE_FAILED', stages_completed: 'SAST', failure_reason: 'SAST gate blocked' },
  ] });
  await assert.rejects(f.service.confirm(await f.project(29), 3, {}), /#127/);
});

test('settings, operator gate, cost cap and ownership are checked before anything is planned', async () => {
  const manual = setup({ projects: [{ id: 29, user_id: 3, name: 'demo', promote_target: 'eks', promote_approval: 'manual' }] });
  await assert.rejects(manual.service.confirm(await manual.project(29), 3, {}), /auto_after_gates/);
  const killed = setup({ engine: fakeEngine({ gate: { enabled: false, reasons: ['Kill switch file present'] } }) });
  await assert.rejects(killed.service.confirm(await killed.project(29), 3, {}), /disabled by the operator \(Kill switch file present\)/);
  const noCap = setup({ env: { INFRA_MAX_HOURLY_COST: 'abc' } });
  await assert.rejects(noCap.service.confirm(await noCap.project(29), 3, {}), /INFRA_MAX_HOURLY_COST is invalid/);
  const f = setup();
  await assert.rejects(f.service.confirm(await f.project(29), 4, {}), status(404), 'only the owner confirms');
  for (const x of [manual, killed, noCap, f]) assert.equal(x.engine.calls.length, 0);
});

test('plan over the cost cap is refused before approval; nothing applied; owner told why', async () => {
  const f = setup({ env: { INFRA_MAX_HOURLY_COST: '0.01' } });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'REFUSED'); assert.match(d.last_error, /over the cap of USD 0\.010/);
  assert.ok(!f.engine.calls.some(c => ['approve', 'apply'].includes(c.name)));
  assert.ok(sentTo(f.transport, 'owner@example.org').some(m => /was not started/.test(m.subject) && /over the cap/.test(m.text)));
});

test('shared environment not running: clear message, nothing applied', async () => {
  const f = setup({ engine: fakeEngine({ failPlan: 'The shared EKS environment is not running; create it first' }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'REFUSED'); assert.equal(d.last_error, 'The shared EKS environment is not running; create it first');
  assert.ok(!f.engine.calls.some(c => c.name === 'apply'));
  const mail = sentTo(f.transport, 'owner@example.org').find(m => /was not started/.test(m.subject));
  assert.match(mail.text, /The shared EKS environment is not running/); assert.doesNotMatch(mail.text, /Terraform plan failed/);
});

test('image of the latest passing run gone locally: applied, promote waits for the next passing run', async () => {
  const f = setup({ imagePresent: false });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).status, 'ACTIVE');
  assert.equal(f.promotes.length, 0);
  assert.match(f.engine.audit.find(a => a.action === 'auto-promote').reason, /next passing run promotes/);
});

test('emailed confirm link: (a) is sent after a passing run, works once, only for the owner', async () => {
  const f = setup();
  const r = await f.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  assert.equal(r.notified, 'confirm');
  const mails = sentTo(f.transport, 'owner@example.org');
  assert.ok(mails.some(m => /pipeline run 126/.test(m.subject)), 'email (c)');
  const a = mails.find(m => /confirm the architecture/.test(m.subject));
  assert.match(a.text, /Detected architecture: one-tier \(components: app\)/); assert.match(a.text, /USD 0\.\d{3} per hour/); assert.match(a.text, /4 hours/);
  const token = /link=([^\s&]+)/.exec(a.text)[1];
  await assert.rejects(f.service.confirm(await f.project(29), 4, { token }), status(404));
  await f.service.confirm(await f.project(29), 3, { token: decodeURIComponent(token) });
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).status, 'ACTIVE');
  await assert.rejects(f.service.links.consume(decodeURIComponent(token), 3, { action: 'confirm', projectId: 29, currentBinding: 'x' }), status(410));
  assert.equal((await f.service.onPipelineFinished({ projectId: 29, executionId: 126 })).notified, 'status', 'no new confirm email while deployed');
});

test('a second confirmation while deployed is refused (one deployment per project)', async () => {
  const f = setup();
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  await assert.rejects(f.service.confirm(await f.project(29), 3, {}), /already has a deployment/);
});

test('flag off: service refuses (404) and the Promote stage keeps its exact master behaviour', async () => {
  const f = setup({ env: { AUTO_DEPLOY_ENABLED: 'false' } });
  await assert.rejects(f.service.status(await f.project(29)), status(404));
  await assert.rejects(f.service.confirm(await f.project(29), 3, {}), status(404));
  assert.equal(await f.service.onPipelineFinished({ projectId: 29, executionId: 126 }), null);
  assert.equal(f.transport.sent.length, 0);
});

test('Promote stage: with auto deploy on and no infrastructure it waits for the owner and plans nothing', async () => {
  const engine = fakeEngine();
  const cfg = { problems: [], context: 'eks-test', registry: 'r', healthPath: '/', rolloutTimeoutSeconds: 60 };
  const base = { project: { id: 29, user_id: 3 }, executionId: 126, settings: { target: 'eks', approval: 'auto_after_gates' }, stagesCompleted: ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'], image: { localImageId: IMAGE, sourceCommit: 'c'.repeat(40) } };
  const deps = { engine, config: cfg, kube: { reachable: async () => true }, registry: {}, audit: async () => {}, required: ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'] };
  const on = await P.promote({ ...base, autoDeploy: true }, deps);
  assert.equal(on.status, 'APPROVAL_REQUIRED'); assert.match(on.reason, /owner must confirm the architecture once/);
  const confirmed = await P.promote({ ...base, autoDeploy: { confirmed: true } }, deps);
  assert.equal(confirmed.status, 'SKIPPED'); assert.match(confirmed.reason, /confirmed earlier, so the project infrastructure is created automatically/);
  const down = await P.promote({ ...base, autoDeploy: { confirmed: true } }, { ...deps, kube: { reachable: async () => false } });
  assert.equal(down.status, 'SKIPPED'); assert.equal(down.reason, 'shared EKS environment not running');
  assert.equal(engine.calls.length, 0, 'no analyze/plan/approve/apply by the stage');
  const off = await P.promote({ ...base, autoDeploy: false }, { ...deps, kube: { reachable: async () => false } });
  assert.notEqual(off.reason, on.reason, 'flag off takes the existing auto_after_gates path');
  assert.ok(engine.calls.some(c => c.name === 'analyze'), 'existing path analyzes and plans by itself');
});

test('confirm never overwrites a plan or infrastructure the administrator manages manually', async () => {
  for (const state of ['AWAITING_APPROVAL', 'APPLIED', 'NEEDS_OPERATOR_REVIEW', 'AWAITING_DESTROY_APPROVAL']) {
    const f = setup();
    f.engine.data[29] = { projectId: 29, status: state };
    await assert.rejects(f.service.confirm(await f.project(29), 3, {}), new RegExp(`infrastructure is ${state} \\(managed manually\\)`));
    assert.equal(f.engine.calls.length, 0, `${state}: nothing analyzed or planned`);
    assert.equal((await f.service.onPipelineFinished({ projectId: 29, executionId: 126 })).skipped, `engine is ${state}`);
    assert.equal(f.engine.calls.length, 0);
  }
});

// ---- a project that was never analyzed (engine state NOT_CONFIGURED) -------------------------------------------
test('a never-analyzed project can be confirmed: NOT_CONFIGURED is an analyzable state (the button was refused for new projects)', async () => {
  const fs = require('node:fs/promises'), os = require('node:os'), path = require('node:path');
  const { WorkloadInfrastructure } = require('../services/eksWorkloadEngine');
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-notcfg-'));
  try {
    // what the real engine reports for a project without metadata.json
    assert.equal((await new WorkloadInfrastructure({ root, source: async () => ({}) }).get(30)).status, 'NOT_CONFIGURED');
  } finally { await fs.rm(root, { recursive: true, force: true }); }
  const f = setup();
  assert.equal((await f.engine.get(29)).status, 'NOT_CONFIGURED'); // the test engine now reports the same
  const r = await f.service.confirm(await f.project(29), 3, {});
  assert.equal(r.status, 'DEPLOYING');
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).status, 'ACTIVE');
  assert.equal(f.engine.calls[0].name, 'analyze');
});

test('NOT_CONFIGURED also lets the status email through; other engine states still block', async () => {
  const f = setup();
  const ctx = await f.project(29);
  assert.equal(await f.service.blocker(ctx), null);
  for (const state of ['AWAITING_APPROVAL', 'APPLIED', 'APPLYING']) {
    const g = setup(); const proj = await g.project(29);
    Object.assign(g.engine.data[29] ||= { projectId: 29 }, { status: state });
    assert.match(await g.service.blocker(proj) || '', new RegExp(`infrastructure is ${state} \\(managed manually\\)`));
  }
});

// ---- a multi-component (three-tier) run promotes one image per component -------------------------------------------
test('promoting the latest run of a three-tier project hands Promote one local image per component', async () => {
  const tag = `cloudsentinel-p29-frontend:run-126-a,cloudsentinel-p29-backend:run-126-a`;
  const f = setup({ executions: [{ id: 126, project_id: 29, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST', failure_reason: null, source_commit: 'c'.repeat(40), image_tag: tag, promote_result: null }],
    deps: () => ({ images: { localId: async ref => `sha256:${/-frontend:/.test(ref) ? 'f' : 'b'}${'0'.repeat(63)}` } }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.equal(f.promotes.length, 1);
  assert.deepEqual(f.promotes[0].imageIds, { frontend: `sha256:f${'0'.repeat(63)}`, backend: `sha256:b${'0'.repeat(63)}` });
  assert.equal(f.promotes[0].localImageId, `sha256:f${'0'.repeat(63)}`);
});

test('a multi-component run waits (does not promote) while one component image is missing locally', async () => {
  const tag = `cloudsentinel-p29-frontend:run-126-a,cloudsentinel-p29-backend:run-126-a`;
  const f = setup({ executions: [{ id: 126, project_id: 29, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST', failure_reason: null, source_commit: 'c'.repeat(40), image_tag: tag, promote_result: null }],
    deps: () => ({ images: { localId: async ref => (/-backend:/.test(ref) ? null : `sha256:${'a'.repeat(64)}`) } }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  assert.equal(f.promotes.length, 0);
  assert.ok(f.engine.audit.some(a => a.action === 'auto-promote' && a.result === 'WAITING'));
});
