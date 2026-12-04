'use strict';
// Shared fixture for the auto-deploy tests: in-memory store, mocked engine (Terraform), mocked mail transport,
// mocked kube, promote and image lookup. Nothing here touches AWS, Docker, Kubernetes, SMTP or a database.
const { AutoDeploy } = require('../services/autoDeploy/service');
const { MemoryStore } = require('../services/autoDeploy/store');
const { Mailer } = require('../services/autoDeploy/mailer');
const { Links, linkKey } = require('../services/autoDeploy/links');
const { config } = require('../services/autoDeploy/config');

const HASH = 'a'.repeat(64), DESTROY_HASH = 'd'.repeat(64), COMMIT = 'c'.repeat(40), IMAGE = 'sha256:' + 'e'.repeat(64);
const PASSED_STAGES = 'SAST, Dependency, IaC, Deploy, DAST';
const SUMMARY = ['aws_cloudwatch_log_group', 'aws_ecr_repository', 'aws_iam_role', 'aws_iam_role_policy', 'aws_secretsmanager_secret']
  .map(type => ({ type, actions: ['create'], address: `module.workload["app"].${type}.this`, projectId: 29 }));
const CLASSIFICATION = { result: 'CONTAINER', architecture: 'one-tier', components: [{ name: 'app', port: 8080, public: true }], database: 'none' };

// Mocked engine with the same contract as services/eksWorkloadEngine.js (status machine, exact-hash approvals).
function fakeEngine({ failPlan = null, failApply = false, failDestroy = false, gate = { enabled: true, reasons: [] } } = {}) {
  const calls = [], audit = [], data = {};
  const rec = (name, ...args) => calls.push({ name, args });
  const fail = (m, status = 409) => Object.assign(new Error(m), { safe: true, status });
  // A never-analyzed project is NOT_CONFIGURED, exactly what the real engine (Planner.get) reports without metadata.json.
  const get = id => (data[id] ||= { projectId: id, status: 'NOT_CONFIGURED' });
  return {
    calls, audit, data, gateState: gate,
    gate() { return this.gateState; },
    async get(id) { return { ...get(id) }; },
    async recordAudit(id, entry) { audit.push({ projectId: id, ...entry }); },
    async analyze(p, who) { rec('analyze', p.id, who); const d = get(p.id); if (['APPLYING', 'APPLIED', 'DESTROYING', 'AWAITING_DESTROY_APPROVAL', 'NEEDS_OPERATOR_REVIEW'].includes(d.status)) throw fail(`Project infrastructure is ${d.status}`); Object.assign(d, { status: 'ANALYZED', commit: COMMIT, classification: CLASSIFICATION }); return { ...d }; },
    async confirm(p, who, input) { rec('confirm', p.id, who, input); const d = get(p.id); d.status = 'CONFIRMED'; return { ...d }; },
    async plan(p, who) {
      rec('plan', p.id, who);
      if (failPlan) throw fail(failPlan);
      const d = get(p.id); if (d.status !== 'CONFIRMED') throw fail('Confirm the architecture before planning');
      Object.assign(d, { status: 'AWAITING_APPROVAL', plan: { hash: HASH, summary: SUMMARY, expiresAt: new Date(Date.now() + 1800e3).toISOString() } }); delete d.approval; return { ...d };
    },
    async approve(p, who, { hash, kind = 'apply', approvedBy }) {
      rec('approve', p.id, who, { hash, kind, approvedBy });
      const d = get(p.id), plan = kind === 'destroy' ? d.destroyPlan : d.plan;
      if (!plan || hash !== plan.hash) throw fail('Plan checksum mismatch');
      d.approval = { kind, hash, userId: who, approvedBy, consumedAt: null }; return { ...d };
    },
    async apply(p, who) {
      rec('apply', p.id, who);
      if (!this.gateState.enabled) throw fail(`Real apply is disabled: ${this.gateState.reasons.join('; ')}`);
      const d = get(p.id); if (d.status !== 'AWAITING_APPROVAL' || d.approval?.userId !== who || d.approval.consumedAt) throw fail('Approval missing');
      d.approval.consumedAt = 'now';
      if (failApply) { d.status = 'NEEDS_OPERATOR_REVIEW'; throw fail('apply failed; operator review required (no retry)'); }
      Object.assign(d, { status: 'APPLIED', outputs: {}, applied: { planHash: HASH, addresses: SUMMARY.map(s => s.address) } }); return { ...d };
    },
    async destroyPlan(p, who) {
      rec('destroyPlan', p.id, who); const d = get(p.id);
      if (!['APPLIED', 'NEEDS_OPERATOR_REVIEW', 'AWAITING_DESTROY_APPROVAL'].includes(d.status)) throw fail('Only applied project infrastructure can be destroyed through this path');
      Object.assign(d, { status: 'AWAITING_DESTROY_APPROVAL', destroyPlan: { hash: DESTROY_HASH, summary: SUMMARY.map(s => ({ ...s, actions: ['delete'] })) } }); delete d.approval; return { ...d };
    },
    async destroy(p, who) {
      rec('destroy', p.id, who);
      if (!this.gateState.enabled) throw fail(`Real apply is disabled: ${this.gateState.reasons.join('; ')}`);
      const d = get(p.id); if (d.status !== 'AWAITING_DESTROY_APPROVAL' || d.approval?.kind !== 'destroy' || d.approval.userId !== who) throw fail('Approval missing');
      if (failDestroy) { d.status = 'NEEDS_OPERATOR_REVIEW'; throw fail('destroy failed; operator review required (no retry)'); }
      Object.assign(d, { status: 'DESTROYED' }); delete d.outputs; return { ...d };
    },
  };
}

const LIVE_URL = 'http://k8s-cloudsen-app-0a1b2c3d4e.elb.ap-south-1.amazonaws.com';
function fakeKube({ failServices = false, reachable = true, liveUrl = LIVE_URL, liveAfter = 0 } = {}) {
  const calls = [];
  let asked = 0;
  return {
    calls,
    async reachable() { return reachable; },
    async liveUrl(ns) { calls.push(['liveUrl', ns]); asked += 1; return asked > liveAfter ? liveUrl : null; },
    async removeServices(ns) { calls.push(['removeServices', ns]); if (failServices) throw Object.assign(new Error('a project Service still exists; its load balancer is not gone'), { safe: true }); },
    async removeNamespace(ns) { calls.push(['removeNamespace', ns]); },
  };
}

const sentTo = (transport, address) => transport.sent.filter(m => m.to === address);

function setup({ env = {}, engine = fakeEngine(), kube = fakeKube(), executions, imagePresent = true, projects, deps = {} } = {}) {
  let t = Date.parse('2026-11-29T00:00:00Z');
  const clock = { now: () => t, advance: ms => { t += ms; } };
  const cfg = config({ AUTO_DEPLOY_ENABLED: 'true', INFRA_MAX_HOURLY_COST: '0.5', INFRA_AUTO_DESTROY_HOURS: '4', PROMOTE_AWS_ACCOUNT: '123456789012', ADMIN_EMAIL: 'admin@example.org', PROMOTE_KUBE_CONTEXT: 'eks-test', ...env });
  const store = new MemoryStore({
    now: clock.now,
    projects: projects || [{ id: 29, user_id: 3, name: 'demo', repo_url: 'https://github.com/o/r', github_token: 'ghp_SECRETSECRETSECRETSECRETSECRET1234', promote_target: 'eks', promote_approval: 'auto_after_gates' },
      { id: 30, user_id: 4, name: 'other', repo_url: 'https://github.com/o/s', github_token: null, promote_target: 'eks', promote_approval: 'auto_after_gates' }],
    users: [{ id: 3, email: 'owner@example.org' }, { id: 4, email: 'other@example.org' }],
    executions: executions || [{ id: 126, project_id: 29, status: 'COMPLETED', stages_completed: PASSED_STAGES, failure_reason: null, source_commit: COMMIT, image_tag: 'cloudsentinel/p-29:126', promote_result: null }],
  });
  const transport = { kind: 'mock', sent: [], sendMail: async m => { transport.sent.push(m); } };
  const promotes = [];
  // A new instance over the same database, engine state and cluster = a backend restart.
  const make = () => {
    const s = new AutoDeploy({
      config: cfg, store, engine, kube, now: clock.now, log: { error() {} }, sleep: async ms => clock.advance(ms),
      mailer: new Mailer({ config: cfg, store, transport, now: clock.now }),
      links: new Links({ store, key: linkKey({ JWT_SECRET: 'unit-test-secret-0123456789abcdef' }), now: clock.now }),
      images: { localId: async ref => (imagePresent && ref ? IMAGE : null) },
      promote: async ({ project, run, localImageId, imageIds }) => { promotes.push({ projectId: project.id, executionId: run.id, localImageId, ...(imageIds ? { imageIds } : {}) }); return { status: 'PROMOTED' }; },
      background: fn => { const p = fn(); s.jobs.push(p); s.lastJob = p; },
      ...(typeof deps === 'function' ? deps({ cfg, store, kube, clock }) : deps),
    });
    s.jobs = [];
    return s;
  };
  return { service: make(), restart: make, store, engine, kube, transport, clock, promotes, cfg, project: id => store.projectById(id) };
}
// Wait for the background deployment started by confirm().
// Wait for the background deployment started by confirm() and for every job it started (live-URL watch).
async function settle(service, projectId = 29) {
  const job = service.inFlight.get(projectId); if (job) await job.promise.catch(() => {});
  for (let i = 0; i < service.jobs.length; i++) await service.jobs[i].catch(() => {});
}

module.exports = { setup, settle, fakeEngine, fakeKube, sentTo, LIVE_URL, HASH, DESTROY_HASH, COMMIT, IMAGE, PASSED_STAGES, SUMMARY, CLASSIFICATION };
