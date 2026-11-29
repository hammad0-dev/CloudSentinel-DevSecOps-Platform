'use strict';
// Auto deploy on by default: confirm once, then every passing push deploys with no click; live load-balancer URL;
// every email type reaches the project owner's account email; shared EKS down = Promote SKIPPED; mail:test script;
// migration 028. Mocked engine, kube, mail transport and in-memory store: no AWS, SMTP, cluster or database.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { setup, settle, fakeEngine, fakeKube, sentTo, LIVE_URL, COMMIT, PASSED_STAGES, CLASSIFICATION } = require('./auto-deploy-fixture');
const { config, startupWarnings } = require('../services/autoDeploy/config');
const { redact } = require('../services/autoDeploy/mailer');
const { templates, outcomeOf } = require('../services/autoDeploy/emails');
const { liveUrlFrom } = require('../services/autoDeploy/kube');
const P = require('../services/promoteStage');
const mailTest = require('../scripts/mail-test');
const migrateScript = require('../scripts/migrate-auto-deploy');

const OWNER = 'owner@example.org';
const H = 3600e3;
const run = (id, extra = {}) => ({ id, project_id: 29, status: 'COMPLETED', stages_completed: PASSED_STAGES, failure_reason: null, source_commit: COMMIT, image_tag: `cloudsentinel/p-29:${id}`, promote_result: null, ...extra });
const subjects = f => sentTo(f.transport, OWNER).map(m => m.subject);

async function confirmedAndDestroyed(opts) {
  const f = setup(opts);
  await f.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await f.service.confirm(await f.project(29), 3, {});
  await settle(f.service);
  await f.service.destroy(await f.project(29), { by: 'owner', actorId: 3 });
  f.engine.calls.length = 0; f.kube.calls.length = 0;
  return f;
}

test('every email type reaches the project owner at their account email (not only the admin)', async () => {
  const f = setup({ executions: [run(126)] });
  await f.service.onPipelineFinished({ projectId: 29, executionId: 126 });             // (c) + (a)
  await f.service.confirm(await f.project(29), 3, {}); await settle(f.service);        // (b) + ready
  f.clock.advance(3.6 * H); await f.service.sweep();                                    // warning
  f.clock.advance(0.5 * H); await f.service.sweep();                                    // destroyed
  const got = subjects(f);
  for (const want of [/pipeline run 126 .*: PASSED/, /confirm the architecture/, /deployment of .* started/, /is live/, /in 30 minutes/, /destroyed/]) assert.ok(got.some(s => want.test(s)), `owner did not get ${want}`);
  assert.ok(f.transport.sent.every(m => m.to === OWNER || m.to === 'admin@example.org'));
  assert.ok(!sentTo(f.transport, 'admin@example.org').some(m => /started|is live|confirm/.test(m.subject)), 'deployment emails go to the owner');
  // failure notices also go to the owner
  const r = setup({ env: { INFRA_MAX_HOURLY_COST: '0.01' } });
  await r.service.confirm(await r.project(29), 3, {}); await settle(r.service);
  assert.ok(subjects(r).some(s => /was not started/.test(s)));
  const a = setup({ engine: fakeEngine({ failApply: true }) });
  await a.service.confirm(await a.project(29), 3, {}); await settle(a.service);
  assert.ok(subjects(a).some(s => /deployment of .* failed/.test(s)));
  const d = setup({ kube: fakeKube({ failServices: true }) });
  await d.service.confirm(await d.project(29), 3, {}); await settle(d.service);
  await d.service.destroy(await d.project(29), { by: 'owner', actorId: 3 }).catch(() => {});
  assert.ok(subjects(d).some(s => /destroying .* FAILED/.test(s)));
});

test('pipeline status email: passed / failed / blocked, with stage results and the report link', async () => {
  const cases = [
    [run(126), 'PASSED', /passed every gate/],
    [run(127, { status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency', failure_reason: 'HIGH security vulnerability found in Dependency stage. Pipeline stopped.' }), 'BLOCKED', /blocked by a security gate/],
    [run(128, { status: 'ERROR', stages_completed: 'SAST', failure_reason: 'git clone failed' }), 'FAILED', /failed/],
  ];
  for (const [execution, outcome, sentence] of cases) {
    const f = setup({ executions: [execution] });
    await f.service.onPipelineFinished({ projectId: 29, executionId: execution.id });
    const m = sentTo(f.transport, OWNER).find(x => /pipeline run/.test(x.subject));
    assert.match(m.subject, new RegExp(`pipeline run ${execution.id} .*: ${outcome}$`));
    assert.match(m.text, sentence);
    assert.match(m.text, /Stages:\n- SAST: PASSED/);
    assert.match(m.text, new RegExp(`Execution report: http://localhost:5173/projects/29/executions/${execution.id}/report`));
    if (outcome !== 'PASSED') { assert.match(m.text, /because: /); assert.ok(!subjects(f).some(s => /confirm the architecture/.test(s)), 'no confirm email for a run that did not pass'); }
  }
  assert.equal(outcomeOf('STAGE_FAILED', 'SAST security review required: unreviewed hotspot'), 'BLOCKED');
  assert.equal(outcomeOf('STAGE_FAILED', 'Promote to EKS failed: rollout failed'), 'FAILED');
});

test('projects that are not in auto mode still get the pipeline status email, and nothing is deployed', async () => {
  const f = setup({ projects: [{ id: 29, user_id: 3, name: 'demo', promote_target: 'none', promote_approval: 'manual' }] });
  assert.deepEqual(await f.service.onPipelineFinished({ projectId: 29, executionId: 126 }), { notified: 'status' });
  assert.deepEqual(subjects(f).map(s => /pipeline run 126/.test(s)), [true]);
  assert.equal(f.engine.calls.length, 0);
});

test('deployment ready: the live load-balancer URL is stored, returned by the API and emailed unredacted', async () => {
  const f = setup();
  await f.service.confirm(await f.project(29), 3, {}); await settle(f.service);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.live_url, LIVE_URL);
  assert.equal((await f.service.status(await f.project(29))).deployment.liveUrl, LIVE_URL);
  const ready = sentTo(f.transport, OWNER).find(m => /is live/.test(m.subject));
  assert.ok(ready.text.includes(LIVE_URL) && ready.html.includes(`href="${LIVE_URL}"`), 'URL kept in text and HTML');
  assert.match(ready.text, /Destroy my deployment: http:\/\/localhost:5173\/cloud\?project=29&link=ad1\./);
  assert.match(ready.text, /destroyed automatically at 2026-11-29 04:00 UTC/);
  assert.doesNotMatch(ready.text, /123456789012|arn:aws/);
  assert.deepEqual(f.kube.calls.filter(c => c[0] === 'liveUrl'), [['liveUrl', 'cloudsentinel-p-29']]);
});

test('live URL: waits for the load balancer address; gives up without an email when it never comes', async () => {
  const slow = setup({ kube: fakeKube({ liveAfter: 3 }) });
  await slow.service.confirm(await slow.project(29), 3, {}); await settle(slow.service);
  assert.equal((await slow.store.currentDeployment(29)).live_url, LIVE_URL);
  assert.equal(slow.kube.calls.filter(c => c[0] === 'liveUrl').length, 4);
  const never = setup({ kube: fakeKube({ liveUrl: null }), env: { AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS: '60' } });
  await never.service.confirm(await never.project(29), 3, {}); await settle(never.service);
  assert.equal((await never.store.currentDeployment(29)).live_url, null);
  assert.ok(!subjects(never).some(s => /is live/.test(s)));
  assert.equal(never.engine.audit.find(a => a.action === 'auto-live-url').result, 'WAITING');
});

test('live URL validation: only http://host[:port], never one containing the account ID', () => {
  const f = setup();
  assert.equal(f.service.safeLiveUrl(LIVE_URL + '/'), LIVE_URL);
  for (const bad of ['javascript:alert(1)', 'http://evil.example/<script>', 'ftp://x.example', 'http://a-123456789012.elb.ap-south-1.amazonaws.com', '']) assert.equal(f.service.safeLiveUrl(bad), null, bad);
  const svc = (type, ingress, port = 80) => ({ spec: { type, ports: [{ port }] }, status: { loadBalancer: { ingress } } });
  assert.equal(liveUrlFrom([svc('ClusterIP', []), svc('LoadBalancer', [{ hostname: 'lb-1.elb.ap-south-1.amazonaws.com' }])]), 'http://lb-1.elb.ap-south-1.amazonaws.com');
  assert.equal(liveUrlFrom([svc('LoadBalancer', [{ ip: '203.0.113.7' }], 8080)]), 'http://203.0.113.7:8080');
  assert.equal(liveUrlFrom([svc('LoadBalancer', [])]), null, 'still provisioning');
});

test('confirmed once: the next push that passes every gate deploys with no click', async () => {
  const f = await confirmedAndDestroyed();
  f.store.executions.push(run(130));
  const r = await f.service.onPipelineFinished({ projectId: 29, executionId: 130 });
  assert.equal(r.started, true);
  await settle(f.service);
  const d = await f.store.currentDeployment(29);
  assert.equal(d.status, 'ACTIVE'); assert.equal(d.live_url, LIVE_URL); assert.equal(d.source_execution_id, 130);
  assert.deepEqual(f.engine.calls.map(c => c.name), ['analyze', 'confirm', 'plan', 'approve', 'apply']);
  assert.equal(f.engine.audit.filter(a => a.action === 'auto-confirm').pop().via, 'standing-confirmation');
  assert.equal(f.engine.audit.filter(a => a.action === 'auto-approve').pop().planHash, d.plan_hash, 'exact plan hash approved and audited');
  const mails = sentTo(f.transport, OWNER);
  assert.equal(mails.filter(m => /confirm the architecture/.test(m.subject)).length, 1, 'confirmation was asked only once');
  assert.match(mails.find(m => /pipeline run 130/.test(m.subject)).text, /automatic deployment started/);
  assert.match(mails.filter(m => /started/.test(m.subject)).pop().text, /architecture was confirmed before, so it is being deployed automatically/);
  assert.equal(f.promotes.pop().executionId, 130);
  assert.equal((await f.service.status(await f.project(29))).confirmation.architecture, 'one-tier');
});

test('confirmed once: a changed architecture asks again and deploys nothing', async () => {
  const f = await confirmedAndDestroyed();
  const analyze = f.engine.analyze.bind(f.engine);
  f.engine.analyze = async (p, who) => { const d = await analyze(p, who); d.classification = { ...CLASSIFICATION, architecture: 'two-tier', components: [{ name: 'frontend' }, { name: 'backend' }] }; f.engine.data[29].classification = d.classification; return d; };
  f.store.executions.push(run(131));
  const r = await f.service.onPipelineFinished({ projectId: 29, executionId: 131 });
  assert.equal(r.notified, 'confirm');
  assert.equal((await f.store.currentDeployment(29)).status, 'DESTROYED');
  assert.ok(!f.engine.calls.some(c => ['plan', 'apply'].includes(c.name)));
  assert.match(sentTo(f.transport, OWNER).filter(m => /confirm the architecture/.test(m.subject)).pop().text, /changed since you last confirmed it \(was: one-tier\)/);
});

test('confirmed once: gates, operator switch, cost cap, limits and a down shared environment still stop it', async () => {
  // a run that did not pass
  const g = await confirmedAndDestroyed();
  g.store.executions.push(run(132, { status: 'STAGE_FAILED', stages_completed: 'SAST', failure_reason: 'CRITICAL security vulnerability found in SAST stage. Pipeline stopped.' }));
  assert.equal((await g.service.onPipelineFinished({ projectId: 29, executionId: 132 })).started, undefined);
  assert.equal(g.engine.calls.length, 0);
  // kill switch / INFRA_APPLY_ENABLED
  const k = await confirmedAndDestroyed();
  k.engine.gateState = { enabled: false, reasons: ['Kill switch file present'] };
  k.store.executions.push(run(133));
  assert.match((await k.service.onPipelineFinished({ projectId: 29, executionId: 133 })).skipped, /disabled by the operator \(Kill switch file present\)/);
  assert.match(sentTo(k.transport, OWNER).find(m => /pipeline run 133/.test(m.subject)).text, /not deployed: Automatic deployment is disabled by the operator/);
  assert.equal(k.engine.calls.length, 0);
  // cost cap over the plan
  const c = await confirmedAndDestroyed();
  c.cfg.maxHourlyCost = 0.01;
  c.store.executions.push(run(134));
  await c.service.onPipelineFinished({ projectId: 29, executionId: 134 }); await settle(c.service);
  assert.equal((await c.store.currentDeployment(29)).status, 'REFUSED');
  assert.ok(!c.engine.calls.some(x => x.name === 'apply'));
  assert.match(sentTo(c.transport, OWNER).filter(m => /was not started/.test(m.subject)).pop().text, /next pipeline run that passes every gate tries again automatically/);
  // one active deployment on the shared cluster
  const l = await confirmedAndDestroyed();
  l.store.executions.push(run(200, { project_id: 30 }));
  await l.service.confirm(await l.project(30), 4, {}); await settle(l.service, 30);
  assert.equal((await l.store.currentDeployment(30)).status, 'ACTIVE');
  l.store.executions.push(run(135)); l.engine.calls.length = 0;
  assert.match((await l.service.onPipelineFinished({ projectId: 29, executionId: 135 })).skipped, /limit is 1/);
  assert.ok(!l.engine.calls.some(x => ['plan', 'apply'].includes(x.name)));
  // shared environment not running
  const s = await confirmedAndDestroyed();
  s.service.kube = fakeKube({ reachable: false });
  s.store.executions.push(run(136));
  assert.equal((await s.service.onPipelineFinished({ projectId: 29, executionId: 136 })).skipped, 'shared EKS environment not running');
  assert.equal(s.engine.calls.length, 0);
  assert.match(sentTo(s.transport, OWNER).find(m => /pipeline run 136/.test(m.subject)).text, /not deployed: shared EKS environment not running/);
});

test('a push to a running deployment: Promote rolls it out, the live URL is recorded, ready is emailed once', async () => {
  const f = setup({ kube: fakeKube({ liveUrl: null }), env: { AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS: '0' } });
  await f.service.confirm(await f.project(29), 3, {}); await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).live_url, null, 'no address yet');
  f.service.kube = fakeKube();
  f.store.executions.push(run(140, { promote_result: { status: 'PROMOTED', reason: 'rolled out' } }));
  const r = await f.service.onPipelineFinished({ projectId: 29, executionId: 140 });
  assert.equal(r.notified, 'status');
  await settle(f.service);
  assert.equal((await f.store.currentDeployment(29)).live_url, LIVE_URL);
  f.store.executions.push(run(141, { promote_result: { status: 'ALREADY_PROMOTED' } }));
  await f.service.onPipelineFinished({ projectId: 29, executionId: 141 }); await settle(f.service);
  assert.equal(subjects(f).filter(s => /is live/.test(s)).length, 1, 'ready email once per deployment');
  assert.match(sentTo(f.transport, OWNER).find(m => /pipeline run 141/.test(m.subject)).text, new RegExp(`Live URL: ${LIVE_URL.replace(/\./g, '\\.')}`));
});

test('Promote stage: shared EKS environment not running is SKIPPED, never FAILED (also with auto deploy off)', async () => {
  const cfg = { problems: [], context: 'eks-test', registry: 'r', healthPath: '/', rolloutTimeoutSeconds: 60 };
  const base = { project: { id: 29, user_id: 3 }, executionId: 126, settings: { target: 'eks', approval: 'auto_after_gates' }, stagesCompleted: ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'], image: { localImageId: 'sha256:' + 'e'.repeat(64), sourceCommit: COMMIT } };
  const deps = engine => ({ engine, config: cfg, kube: { reachable: async () => true }, registry: {}, audit: async () => {}, required: ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'] });
  const off = await P.promote({ ...base, autoDeploy: false }, deps(fakeEngine({ failPlan: 'The shared EKS environment is not running; create it first' })));
  assert.equal(off.status, 'SKIPPED'); assert.equal(off.reason, 'shared EKS environment not running');
  const unreachable = await P.promote({ ...base, autoDeploy: true }, { ...deps(fakeEngine()), kube: { reachable: async () => { throw new Error('dial tcp: i/o timeout'); } } });
  assert.equal(unreachable.status, 'SKIPPED'); assert.equal(unreachable.reason, 'shared EKS environment not running');
});

test('redact keeps only the listed live URL; every other AWS host, ARN and account ID is still removed', () => {
  const text = `open ${LIVE_URL} not other.elb.ap-south-1.amazonaws.com arn:aws:iam::123456789012:role/x 123456789012`;
  const out = redact(text, [LIVE_URL]);
  assert.ok(out.includes(LIVE_URL));
  assert.doesNotMatch(out.split(LIVE_URL).join(''), /amazonaws\.com|arn:aws|123456789012/);
  assert.doesNotMatch(redact(text), /amazonaws\.com/, 'nothing kept by default');
});

test('startup warns while PUBLIC_APP_URL is localhost; links use PUBLIC_APP_URL', () => {
  assert.ok(startupWarnings(config({})).some(w => /PUBLIC_APP_URL is http:\/\/localhost:5173/.test(w)));
  assert.ok(startupWarnings(config({ PUBLIC_APP_URL: 'http://127.0.0.1:5173' })).some(w => /PUBLIC_APP_URL/.test(w)));
  const pub = config({ PUBLIC_APP_URL: 'https://cloudsentinel.example.org/', FRONTEND_URL: 'http://localhost:5173' });
  assert.equal(pub.publicAppUrl, 'https://cloudsentinel.example.org');
  assert.ok(!startupWarnings(pub).some(w => /PUBLIC_APP_URL/.test(w)));
  assert.deepEqual(startupWarnings(config({ AUTO_DEPLOY_ENABLED: 'false' })), []);
  const f = setup({ env: { PUBLIC_APP_URL: 'https://cloudsentinel.example.org' } });
  assert.equal(f.service.cloudUrl(29, 'ad1.x'), 'https://cloudsentinel.example.org/cloud?project=29&link=ad1.x');
});

test('npm run mail:test: OK through the configured SMTP, the error otherwise, never a credential', async () => {
  const env = { SMTP_HOST: 'smtp.example.org', SMTP_PORT: '587', SMTP_USER: 'sender@example.org', SMTP_PASS: 'pa55-w0rd-value', EMAIL_FROM: 'CloudSentinel <sender@example.org>' };
  const lines = []; const out = l => lines.push(l);
  const sent = [];
  assert.equal(await mailTest.run({ argv: ['me@example.org'], env, transport: { sendMail: async m => sent.push(m) }, out, err: out }), 0);
  assert.match(lines.pop(), /^OK: test email sent to me@example\.org via smtp\.example\.org:587/);
  assert.equal(sent[0].from, 'CloudSentinel <sender@example.org>'); assert.match(sent[0].subject, /test email/);
  const failing = { sendMail: async () => { throw Object.assign(new Error('Invalid login for sender@example.org with pa55-w0rd-value: 535 5.7.8 Username and Password not accepted'), { code: 'EAUTH', responseCode: 535 }); } };
  assert.equal(await mailTest.run({ argv: ['me@example.org'], env, transport: failing, out, err: out }), 1);
  const e = lines.pop();
  assert.match(e, /^ERROR: not sent via smtp\.example\.org:587 .*EAUTH 535: .*Username and Password not accepted/);
  assert.doesNotMatch(e, /pa55-w0rd-value|sender@example\.org/);
  assert.equal(await mailTest.run({ argv: ['me@example.org'], env: {}, out, err: out }), 2);
  assert.match(lines.pop(), /SMTP is not configured.*Nothing was sent/);
  assert.equal(await mailTest.run({ argv: [], env, out, err: out }), 64);
});

test('migration 028: backs up, sets every project to eks + auto_after_gates and makes it the default; idempotent', async () => {
  const sql = fs.readFileSync(path.join(__dirname, '../migrations/028_auto_deploy_default.sql'), 'utf8');
  assert.match(sql, /BACK UP THE DATABASE FIRST/);
  assert.match(sql, /UPDATE projects SET promote_target = 'eks', promote_approval = 'auto_after_gates'/);
  assert.match(sql, /ALTER COLUMN promote_target SET DEFAULT 'eks'/);
  assert.match(sql, /ALTER COLUMN promote_approval SET DEFAULT 'auto_after_gates'/);
  assert.match(sql, /INSERT INTO projects_promote_before_028[\s\S]*WHERE NOT EXISTS \(SELECT 1 FROM projects_promote_before_028\)/, 'previous values saved on the first run only');
  for (const stmt of sql.match(/^(CREATE|ALTER TABLE \S+ ADD)[^;]*/gm)) assert.match(stmt, /IF NOT EXISTS|ALTER COLUMN/, `not idempotent: ${stmt.slice(0, 60)}`);
  assert.doesNotMatch(sql, /DROP |TRUNCATE|DELETE FROM/i);
  const applied = [];
  await migrateScript.migrate({ query: async q => applied.push(q) });
  assert.equal(applied.length, 3); assert.match(applied[0], /^-- 027/); assert.match(applied[1], /^-- 028/); assert.match(applied[2], /^-- 029/);
  // the script refuses to run without --backed-up and prints the backup reminder
  const r = spawnSync(process.execPath, [path.join(__dirname, '../scripts/migrate-auto-deploy.js')], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /Back up the database first/); assert.match(r.stdout, /pg_dump/); assert.match(r.stderr, /Not applied: re-run with --backed-up/);
});
