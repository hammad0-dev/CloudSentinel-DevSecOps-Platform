'use strict';
// End to end with mocks (item 7): the whole state machine, every email checked for secrets, and flag off = master.
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup, settle, fakeEngine, fakeKube, LIVE_URL } = require('./auto-deploy-fixture');
const P = require('../services/promoteStage');

const FORBIDDEN = [
  /(?<![0-9])[0-9]{12}(?![0-9])/, /arn:aws/i, /amazonaws\.com/i, /\bAKIA[A-Z0-9]{16}\b/, /\beyJ[A-Za-z0-9_-]{8,}\./,
  /ghp_[A-Za-z0-9]+/, /github_token/i, /unit-test-secret/, /SMTP_PASS|smtp-password-value/, /password\s*[:=]\s*(?!<redacted>)\S/i,
];
// The project's own live load-balancer URL is the one AWS host name that is allowed (validated, no account ID).
const clean = (m, label) => { for (const re of FORBIDDEN) for (const part of ['subject', 'text', 'html']) assert.doesNotMatch(m[part].split(LIVE_URL).join('<live-url>'), re, `${label}: ${part} matches ${re}`); };

test('full lifecycle: confirm -> plan -> checks -> apply -> promote -> warning -> TTL destroy; every email is clean', async () => {
  const f = setup({ env: { SMTP_PASS: 'smtp-password-value' } });
  await f.service.onPipelineFinished({ projectId: 29, executionId: 126 });              // (c) + (a)
  await f.service.confirm(await f.project(29), 3, {});                                   // (b)
  await settle(f.service);
  f.clock.advance(3.6 * 3600e3); await f.service.sweep();                                // warning
  f.clock.advance(0.5 * 3600e3); await f.service.sweep();                                // (d)
  f.service.bootTime = f.clock.now() - 1; f.clock.advance(2 * 3600e3 + 1000); await f.service.sweep(); // (e)
  const subjects = f.transport.sent.map(m => m.subject);
  for (const want of [/pipeline run 126/, /confirm the architecture/, /deployment of .* started/, /in 30 minutes/, /destroyed/, /idle/]) assert.ok(subjects.some(s => want.test(s)), `missing ${want}`);
  f.transport.sent.forEach((m, i) => clean(m, `email ${i} (${m.subject})`));
  assert.deepEqual(f.engine.calls.map(c => c.name), ['analyze', 'analyze', 'confirm', 'plan', 'approve', 'apply', 'destroyPlan', 'approve', 'destroy']);
  assert.equal(f.promotes.length, 1);
});

test('cloud identifiers inside error messages never reach an email', async () => {
  const msg = 'AccessDenied for arn:aws:iam::123456789012:user/cloudsentinel-dev calling abc123.gr7.ap-south-1.eks.amazonaws.com (AKIAABCDEFGHIJKLMNOP)';
  const f = setup({ engine: fakeEngine({ failPlan: msg }) });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  const m = f.transport.sent.find(x => /was not started/.test(x.subject));
  assert.ok(m); clean(m, 'refused email');
  assert.match(m.text, /<arn>/); assert.match(m.text, /<aws-host>/);
  const g = setup({ kube: fakeKube({ failServices: true }) });
  await g.service.confirm(await g.project(29), 3, {}); await settle(g.service);
  await assert.rejects(g.service.destroy(await g.project(29), { by: 'owner', actorId: 3 }));
  g.transport.sent.forEach((x, i) => clean(x, `destroy-failure email ${i}`));
});

test('flag off: the pipeline Promote entry point keeps the master auto_after_gates behaviour', async t => {
  const old = { ...process.env }; t.after(() => { process.env = old; });
  const pool = { query: async sql => {
    if (/promote_target, promote_approval FROM projects/.test(sql)) return { rows: [{ promote_target: 'eks', promote_approval: 'auto_after_gates' }] };
    if (/FROM projects WHERE id=\$1 AND user_id=\$2/.test(sql)) return { rows: [{ id: 29, user_id: 3 }] };
    return { rows: [] };
  } };
  const args = engine => ({ pool, projectId: 29, executionId: 126, userId: 3, stagesCompleted: ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'],
    deployResult: { localImageId: 'sha256:' + 'e'.repeat(64), sourceCommit: 'c'.repeat(40) },
    deps: { engine, config: { problems: [], context: 'x', registry: 'r', healthPath: '/', rolloutTimeoutSeconds: 60 }, kube: { reachable: async () => false }, registry: {}, audit: async () => {} } });
  process.env.AUTO_DEPLOY_ENABLED = 'false';
  const offEngine = fakeEngine({ gate: { enabled: false, reasons: ['INFRA_APPLY_ENABLED is not true'] } });
  const off = await P.runForPipeline(args(offEngine));
  assert.equal(off.status, 'NEEDS_REVIEW'); assert.match(off.reason, /automatic approval blocked: INFRA_APPLY_ENABLED is not true/);
  assert.deepEqual(offEngine.calls.map(c => c.name), ['analyze', 'confirm', 'plan'], 'master path: the stage analyzes and plans by itself');
  process.env.AUTO_DEPLOY_ENABLED = 'true';
  const onEngine = fakeEngine();
  const on = await P.runForPipeline(args(onEngine));
  assert.equal(on.status, 'SKIPPED'); assert.equal(on.reason, 'shared EKS environment not running', 'cluster unreachable: skipped, never failed');
  assert.equal(onEngine.calls.length, 0, 'flag on: plans nothing');
  delete process.env.AUTO_DEPLOY_ENABLED; // default = on
  const defEngine = fakeEngine();
  const def = await P.runForPipeline({ ...args(defEngine), deps: { ...args(defEngine).deps, kube: { reachable: async () => true } } });
  assert.equal(def.status, 'APPROVAL_REQUIRED', 'on by default: waits for the owner'); assert.equal(defEngine.calls.length, 0);
});
