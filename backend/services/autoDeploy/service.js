'use strict';
// Auto-deploy (docs/auto-deploy.md): the project owner confirms the architecture once; CloudSentinel then plans,
// checks, approves the exact plan hash on the owner's behalf, applies, and promotes the latest passing image.
// Built on promote_approval=auto_after_gates (no parallel mode) and on the existing engine
// (services/eksWorkloadEngine.js): every engine gate still applies (INFRA_APPLY_ENABLED, kill switch, protected
// projects, allowlist, single-use hash approval, account/region), and the shared cluster is never created here.
//
//   pipeline run passes every gate -> email (a) "confirm your architecture"
//   owner confirms (Cloud page or emailed link) -> checks (gates of the LATEST run, settings, operator gate, cost cap,
//   limits) -> engine analyze + confirm + plan -> cost cap on the plan -> system approval of the plan hash (audit.jsonl)
//   -> email (b) -> engine apply -> ACTIVE (auto-destroy timer) -> promote the latest passing run's image if it is
//   still present locally, otherwise the next passing run promotes it.
const { templates } = require('./emails');
const { estimate, withinCap } = require('./cost');
const { requiredStages } = require('../promoteStage');

const fail = (message, status = 409) => Object.assign(new Error(message), { safe: true, status });
const OPEN = ['DEPLOYING', 'ACTIVE', 'DESTROYING', 'DESTROY_FAILED'];
const principalFor = ownerId => `auto-deploy:user-${ownerId}`;
const stagesOf = execution => String(execution?.stages_completed || '').split(',').map(s => s.trim()).filter(Boolean);

// A run passed every gate when it COMPLETED and every required stage (SAST, Dependency, IaC, Deploy incl. the image
// scan, DAST, and Active DAST when enabled) is recorded as completed. Anything else is refused.
function gateResult(execution, env = process.env) {
  if (!execution) return { passed: false, reason: 'the project has no pipeline run yet' };
  const done = stagesOf(execution), missing = requiredStages(env).filter(s => !done.includes(s));
  if (execution.status !== 'COMPLETED') return { passed: false, reason: `the latest pipeline run (#${execution.id}) ended with ${execution.status}${execution.failure_reason ? `: ${String(execution.failure_reason).slice(0, 200)}` : ''}` };
  if (missing.length) return { passed: false, reason: `the latest pipeline run (#${execution.id}) did not pass ${missing.join(', ')}` };
  return { passed: true, executionId: execution.id };
}

class AutoDeploy {
  // deps: { config, store, engine, mailer, links, kube, promote({project, run, localImageId}), images: {localId(ref)},
  //         now, log, background(fn) }
  constructor(deps) {
    Object.assign(this, { now: () => Date.now(), log: console, background: fn => { fn().catch(e => this.log.error?.(`[auto-deploy] ${e.safe ? e.message : 'unexpected error'}`)); } }, deps);
    this.cfg = deps.config;
    this.inFlight = new Map(); // projectId -> promise (one operation per project in this process)
  }
  enabled() { return this.cfg.enabled === true; }
  assertEnabled() { if (!this.enabled()) throw fail('Auto deploy is disabled', 404); }
  link(path) { return `${this.cfg.publicAppUrl}${path}`; }
  cloudUrl(projectId, token) { return this.link(`/cloud?project=${projectId}${token ? `&link=${encodeURIComponent(token)}` : ''}`); }
  autoMode(project) { return project.promote_target === 'eks' && project.promote_approval === 'auto_after_gates'; }

  async notifyOwner(project, kind, dedupeKey, message) {
    const to = await this.store.userEmail(project.user_id).catch(() => null);
    return this.mailer.send({ to, kind, dedupeKey, ...message });
  }
  async notifyAdmins(kind, dedupeKey, message) {
    for (const to of this.cfg.adminEmails) await this.mailer.send({ to, kind, dedupeKey, ...message });
  }
  async audit(projectId, entry) { await this.engine.recordAudit(projectId, { by: 'auto-deploy', ...entry }).catch(() => {}); }

  // ---- status for the Cloud page ------------------------------------------------------------------------------
  async status(project) {
    this.assertEnabled();
    const [execution, deployment] = await Promise.all([this.store.latestExecution(project.id), this.store.currentDeployment(project.id)]);
    const gate = gateResult(execution);
    const operator = this.engine.gate();
    return {
      enabled: true, autoMode: this.autoMode(project),
      latestRun: execution ? { id: execution.id, status: execution.status, gatesPassed: gate.passed, reason: gate.passed ? null : gate.reason } : null,
      operatorReady: operator.enabled, costCapSet: this.cfg.maxHourlyCost !== null, ttlHours: this.cfg.ttlHours,
      deployment: deployment && { id: deployment.id, status: deployment.status, architecture: deployment.architecture, estimatedHourlyCost: deployment.estimated_hourly_cost === null ? null : Number(deployment.estimated_hourly_cost), confirmedAt: deployment.confirmed_at, appliedAt: deployment.applied_at, expiresAt: deployment.expires_at, destroyedAt: deployment.destroyed_at, error: deployment.last_error },
    };
  }

  // ---- (a) after every pipeline run of an auto-mode project ----------------------------------------------------
  async onPipelineFinished({ projectId, executionId }) {
    if (!this.enabled()) return null;
    const project = await this.store.projectById(projectId);
    if (!project || !this.autoMode(project)) return null;
    const execution = await this.store.executionById(executionId);
    if (!execution || execution.project_id !== projectId) return null;
    const gate = gateResult(execution);
    const deployment = await this.store.currentDeployment(projectId);
    // (c) pipeline and deployment status
    const promote = execution.promote_result && typeof execution.promote_result === 'object' ? execution.promote_result : null;
    await this.notifyOwner(project, 'pipeline-status', `pipeline:${executionId}`, templates.pipelineStatus({
      project, executionId, status: execution.status, stages: this.stageRows(execution),
      blockedReason: gate.passed ? null : gate.reason, deployment: promote ? `${promote.status}${promote.reason ? ` (${promote.reason})` : ''}` : (deployment ? deployment.status : null),
      reportLink: this.link(`/projects/${projectId}/executions/${executionId}/report`),
    }));
    if (!gate.passed || (deployment && OPEN.includes(deployment.status))) return { notified: 'status' };
    return this.requestConfirmation(project, execution);
  }
  stageRows(execution) {
    const done = stagesOf(execution);
    const rows = requiredStages().map(stage => ({ stage, result: done.includes(stage) ? 'PASSED' : execution.status === 'COMPLETED' ? 'NOT RUN' : 'NOT PASSED' }));
    if (done.includes('Promote')) rows.push({ stage: 'Promote', result: execution.status === 'COMPLETED' ? 'PASSED' : 'FAILED' });
    return rows;
  }

  // Sends (a) once per analysed commit + architecture. Analyze reads the repository only (no cloud call); it is not
  // run while the engine holds a plan or infrastructure (so an administrator's manual plan is never overwritten).
  async requestConfirmation(project, execution) {
    const current = await this.engine.get(project.id);
    if (!['NOT_STARTED', 'ANALYZED', 'CONFIRMED', 'MANUAL_REVIEW', 'STATIC_SITE', 'DESTROYED', undefined].includes(current.status)) return { notified: 'status', skipped: `engine is ${current.status}` };
    const data = await this.engine.analyze(project, principalFor(project.user_id));
    if (data.classification?.result !== 'CONTAINER') return { notified: 'status', skipped: 'not a container project' };
    const architecture = data.classification.architecture;
    const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'confirm', binding: `${data.commit}:${architecture}` });
    const est = estimate({ classification: data.classification });
    await this.notifyOwner(project, 'confirm', `confirm:${project.id}:${data.commit}:${architecture}`, templates.confirmArchitecture({
      project, architecture, components: (data.classification.components || []).map(c => c.name), estimate: est.perHour, ttlHours: this.cfg.ttlHours, link: this.cloudUrl(project.id, token),
    }));
    return { notified: 'confirm', executionId: execution.id };
  }

  // ---- owner confirms (button: no token; emailed link: token) -------------------------------------------------
  async confirm(project, userId, { token = null, architecture: chosen } = {}) {
    this.assertEnabled();
    if (project.user_id !== userId) throw fail('Project not found', 404); // only the owner confirms
    if (!this.autoMode(project)) throw fail('Auto deploy needs Promote target "eks" with approval "auto_after_gates" for this project');
    const execution = await this.store.latestExecution(project.id);
    const gate = gateResult(execution);
    if (!gate.passed) throw fail(`Cannot confirm: ${gate.reason}. Fix the findings and run the pipeline again.`);
    const operator = this.engine.gate();
    if (!operator.enabled) throw fail(`Automatic deployment is disabled by the operator (${operator.reasons.join('; ')})`);
    const cap = withinCap({ perHour: 0, unknown: [] }, this.cfg.maxHourlyCost);
    if (!cap.ok) throw fail(cap.reason);
    if (this.inFlight.has(project.id)) throw fail('An operation for this project is already running');
    const open = await this.store.currentDeployment(project.id);
    if (open && OPEN.includes(open.status)) throw fail(`This project already has a deployment (${open.status}); destroy it first`);

    const principal = principalFor(project.user_id);
    let data = await this.engine.analyze(project, principal);
    if (data.classification?.result !== 'CONTAINER') throw fail('This repository needs a manual architecture review; auto deploy supports container projects only');
    const architecture = chosen || data.classification.architecture;
    if (token) await this.links.consume(token, userId, { action: 'confirm', projectId: project.id, currentBinding: `${data.commit}:${architecture}` });
    data = await this.engine.confirm(project, principal, { architecture });
    if (data.status !== 'CONFIRMED') throw fail(`The architecture needs a manual review (${data.status})`);
    const created = await this.store.createDeployment({
      projectId: project.id, userId: project.user_id, architecture, sourceExecutionId: gate.executionId,
      expiresAt: new Date(this.now() + this.cfg.ttlHours * 3600 * 1000).toISOString(), maxActive: this.cfg.maxActive, maxPerUser: this.cfg.maxPerUser,
    });
    if (!created.ok) throw fail(created.reason);
    await this.audit(project.id, { action: 'auto-confirm', userId, architecture, executionId: gate.executionId, via: token ? 'email-link' : 'cloud-page' });
    const job = this.deploy(project, created.deployment, gate.executionId);
    this.inFlight.set(project.id, job);
    this.background(() => job.finally(() => this.inFlight.delete(project.id)));
    return { status: 'DEPLOYING', deploymentId: created.deployment.id };
  }

  // plan -> cost cap -> system approval -> apply -> promote
  async deploy(project, deployment, executionId) {
    const principal = principalFor(project.user_id), id = deployment.id;
    let data;
    try { data = await this.engine.plan(project, principal); }
    catch (e) { return this.refuse(project, id, e.safe ? e.message : 'planning failed; nothing applied'); }
    const est = estimate({ summary: data.plan.summary, classification: data.classification });
    const cap = withinCap(est, this.cfg.maxHourlyCost);
    await this.store.updateDeployment(id, { plan_hash: data.plan.hash, estimated_hourly_cost: est.perHour });
    if (!cap.ok) return this.refuse(project, id, cap.reason);
    const reason = 'owner confirmed architecture + gates passed';
    await this.audit(project.id, { action: 'auto-approve', userId: project.user_id, planHash: data.plan.hash, reason, executionId, estimatedHourlyCost: est.perHour, resources: data.plan.summary.length });
    try { await this.engine.approve(project, principal, { hash: data.plan.hash, approvedBy: `owner confirmed architecture and gates passed (execution ${executionId})` }); }
    catch (e) { return this.refuse(project, id, e.safe ? e.message : 'approval failed; nothing applied'); }
    const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'destroy', binding: `plan:${data.plan.hash}` });
    const fresh = await this.store.deploymentById(id);
    await this.notifyOwner(project, 'started', `started:${id}`, templates.deploymentStarted({ project, expiresAt: fresh.expires_at, destroyLink: this.cloudUrl(project.id, token), cloudUrl: this.cloudUrl(project.id), estimate: est.perHour }));
    try { data = await this.engine.apply(project, principal); }
    catch (e) { return this.applyFailed(project, id, e); }
    await this.store.updateDeployment(id, { status: 'ACTIVE', applied_at: new Date(this.now()).toISOString(), last_error: null });
    await this.audit(project.id, { action: 'auto-apply', result: 'APPLIED', planHash: data.applied?.planHash || null });
    await this.promoteLatest(project, id);
    return this.store.deploymentById(id);
  }

  async refuse(project, id, reason) {
    await this.store.updateDeployment(id, { status: 'REFUSED', last_error: reason.slice(0, 400) });
    await this.audit(project.id, { action: 'auto-deploy-refused', reason: reason.slice(0, 400) });
    await this.notifyOwner(project, 'refused', `refused:${id}`, templates.deploymentRefused({ project, reason }));
    return this.store.deploymentById(id);
  }

  async applyFailed(project, id, error) {
    const reason = error?.safe ? error.message : 'apply failed';
    await this.store.updateDeployment(id, { status: 'DESTROY_FAILED', last_error: reason.slice(0, 400) });
    await this.audit(project.id, { action: 'auto-apply', result: 'FAILED', error: reason.slice(0, 400) });
    const message = templates.applyFailed({ project, at: new Date(this.now()), recovered: false });
    await this.notifyOwner(project, 'apply-failed', `apply-failed:${id}`, message);
    await this.notifyAdmins('apply-failed', `apply-failed:${id}`, message);
    return this.store.deploymentById(id);
  }

  // Promote the image of the latest run that passed every gate, if that image is still present locally.
  async promoteLatest(project, id) {
    const run = await this.store.latestPassingRun(project.id);
    if (!run || !gateResult(run).passed || !/^[a-f0-9]{40}$/.test(run.source_commit || '') || !run.image_tag) {
      await this.audit(project.id, { action: 'auto-promote', result: 'WAITING', reason: 'no passing run with a recorded commit and image; the next passing run promotes' });
      return null;
    }
    const localImageId = await this.images.localId(run.image_tag).catch(() => null);
    if (!localImageId) {
      await this.audit(project.id, { action: 'auto-promote', result: 'WAITING', executionId: run.id, reason: 'the image of the latest passing run is no longer present locally; the next passing run promotes' });
      return null;
    }
    const result = await this.promote({ project, run, localImageId }).catch(e => ({ status: 'FAILED', reason: e.safe ? e.message : 'promote failed' }));
    await this.audit(project.id, { action: 'auto-promote', result: result?.status || 'UNKNOWN', executionId: run.id });
    return result;
  }
}

module.exports = { AutoDeploy, gateResult, principalFor, OPEN };
