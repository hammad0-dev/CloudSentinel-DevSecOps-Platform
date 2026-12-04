'use strict';
// Auto-deploy (docs/auto-deploy.md): the project owner confirms the architecture once; CloudSentinel then plans,
// checks, approves the exact plan hash on the owner's behalf, applies, and promotes the latest passing image.
// Built on promote_approval=auto_after_gates (no parallel mode) and on the existing engine
// (services/eksWorkloadEngine.js): every engine gate still applies (protected projects, allowlist, single-use hash
// approval, account/region). With AUTO_DEPLOY_MANAGE_GATES (default on) the kill-switch file is lifted and apply is
// enabled only around this flow's own apply/destroy (services/applyLease.js). With AUTO_DEPLOY_CREATE_SHARED (default
// on) a missing shared EKS environment is created first (sharedEnv.js: plan, policy checks, cost cap, apply, platform).
//
//   pipeline run passes every gate -> email (c) pipeline status, and
//     - architecture never confirmed for this project -> email (a) "confirm your architecture"
//     - confirmed before (same architecture) and no deployment -> automatic deployment (no click), as below
//     - architecture changed since the confirmation -> email (a) again; nothing is deployed until confirmed
//   owner confirms (Cloud page or emailed link) -> checks (gates of the LATEST run, settings, operator gate, cost cap,
//   limits) -> engine analyze + confirm + plan -> cost cap on the plan -> system approval of the plan hash (audit.jsonl)
//   -> email (b) -> engine apply -> ACTIVE (auto-destroy timer) -> promote the latest passing run's image if it is
//   still present locally, otherwise the next passing run promotes it -> live load-balancer URL stored -> email
//   "deployment ready" with the URL.
const { templates, outcomeOf, localizeTimes } = require('./emails');
const { estimate, withinCap } = require('./cost');
const { requiredStages, SUCCESS } = require('../promoteStage');
const { namespaceFor } = require('./kube');
const { loginProblem } = require('./awsLogin');

// code: a stable reason for the Cloud page (SHARED_ENV_DOWN, RUN_NOT_ELIGIBLE, LINK_UNUSABLE, COST_CAP, NOT_OWNER).
const fail = (message, status = 409, code = undefined) => Object.assign(new Error(message), { safe: true, status, ...(code ? { code } : {}) });
const SHARED_DOWN = 'shared EKS environment not running';
const OPEN = ['DEPLOYING', 'ACTIVE', 'DESTROYING', 'DESTROY_FAILED'];
// Engine states in which a fresh analysis cannot discard anything (no plan awaiting approval, no infrastructure).
const ANALYZABLE = ['NOT_STARTED', 'NOT_CONFIGURED', 'ANALYZED', 'CONFIRMED', 'MANUAL_REVIEW', 'STATIC_SITE', 'DESTROYED', undefined];
const principalFor = ownerId => `auto-deploy:user-${ownerId}`;
// Identity of a detected architecture: a change in it (tiers, components, database) needs a new confirmation.
const architectureKey = c => `${c?.architecture || 'unknown'}|${(c?.components || []).map(x => x.name).sort().join(',')}|${c?.database || 'none'}`.slice(0, 300);
const LIVE_URL = /^http:\/\/[a-z0-9.-]{4,253}(:[0-9]{1,5})?$/;
const stagesOf = execution => String(execution?.stages_completed || '').split(',').map(s => s.trim()).filter(Boolean);
// Problems an operator must fix by hand before the automatic flow can continue (email "action needed" to admins).
const ACTION_CODES = new Set(['AWS_LOGIN_EXPIRED', 'AWS_LOGIN_UNCHECKED', 'SHARED_ENV_UNREACHABLE', 'SHARED_ENV_BUSY', 'SHARED_ENV_UNCHECKED', 'LOCAL_TFVARS_MISSING']);
const LOGIN_CODES = new Set(['AWS_LOGIN_EXPIRED', 'AWS_LOGIN_UNCHECKED']);

// Creation progress for the Cloud and CI/CD pages: plan -> checks -> apply -> platform install (shared environment;
// skipped when it was already running) -> deploy the app -> waiting for the load balancer. Pure; from the status API.
const STEPS = [
  ['plan', 'Plan'], ['checks', 'Checks (Trivy, plan policy, cost cap)'], ['apply', 'Apply'], ['platform', 'Platform install'],
  ['deploy', 'Deploy the app'], ['load_balancer', 'Waiting for load balancer'],
];
const SHARED_STEP = { plan: 'plan', checks: 'checks', apply: 'apply', platform: 'platform', wait: 'platform' };
function progressOf({ deployment: d, sharedEnvironment: sh } = {}) {
  if (!d || !['DEPLOYING', 'ACTIVE', 'REFUSED'].includes(d.status)) return null;
  const failed = d.status === 'REFUSED';
  // Refused before the shared environment started (preflight: sign-in, local.tfvars, unreachable cluster).
  const preflight = !d.sharedEnv && /shared EKS|AWS sign-in|local\.tfvars/i.test(String(d.error || ''));
  const sharedSteps = ['creating', 'created'].includes(d.sharedEnv) || preflight;
  let current;
  if (d.status === 'ACTIVE') current = d.liveUrl ? null : 'load_balancer';
  else if (d.sharedEnv === 'creating') current = (['CREATING', 'FAILED'].includes(sh?.state) ? SHARED_STEP[sh.phase] : null) || (['READY', 'EXTERNAL'].includes(sh?.state) ? 'deploy' : 'plan');
  else current = preflight ? 'plan' : 'deploy';
  const order = STEPS.map(([k]) => k), at = current ? order.indexOf(current) : order.length;
  const steps = STEPS.map(([key, label], i) => {
    if (i < 4 && !sharedSteps) return { key, label, state: 'skipped', note: 'shared environment already running' };
    return { key, label, state: i < at ? 'done' : i === at ? (failed ? 'failed' : 'current') : 'pending' };
  });
  return { steps, current, failed, detail: failed ? d.error || null : null };
}

// A run passed every gate when it COMPLETED and every required stage (SAST, Dependency, IaC, Deploy incl. the image
// scan, DAST, and Active DAST when enabled) is recorded as completed. Anything else is refused.
// The Minikube test environment that DAST runs against: ready | failed | needs fix | not run.
function testEnvironment(execution) {
  if (stagesOf(execution).includes('Deploy')) return 'ready';
  if (execution?.status === 'NEEDS_FIX') return 'needs fix';
  if (/^(Deploy stage|Test environment for DAST) failed/i.test(String(execution?.failure_reason || ''))) return 'failed';
  return 'not run';
}

function gateResult(execution, env = process.env) {
  if (!execution) return { passed: false, reason: 'the project has no pipeline run yet' };
  const done = stagesOf(execution), missing = requiredStages(env).filter(s => !done.includes(s));
  if (execution.status !== 'COMPLETED') return { passed: false, reason: `the latest pipeline run (#${execution.id}) ended with ${execution.status}${execution.failure_reason ? `: ${String(execution.failure_reason).slice(0, 200)}` : ''}` };
  // "Deploy" is the DAST test environment (Minikube); it is not shown as a stage of its own.
  if (missing.length) return { passed: false, reason: `the latest pipeline run (#${execution.id}) did not pass ${[...new Set(missing.map(s => (s === 'Deploy' ? 'DAST (test environment)' : s)))].join(', ')}` };
  return { passed: true, executionId: execution.id };
}

// GET with a 5 s timeout; 2xx/3xx = healthy. Used only for the project's own load-balancer URL.
function defaultProbe(url) {
  return new Promise(resolve => {
    const req = require('node:http').get(url, { timeout: 5000 }, res => { res.resume(); resolve({ ok: res.statusCode >= 200 && res.statusCode < 400, detail: `HTTP ${res.statusCode}` }); });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, detail: 'timeout after 5 s' }); });
    req.on('error', e => resolve({ ok: false, detail: /ENOTFOUND|EAI_AGAIN/.test(e.code || '') ? 'the name does not resolve yet' : 'no response' }));
  });
}

class AutoDeploy {
  // deps: { config, store, engine, mailer, links, kube, promote({project, run, localImageId}), images: {localId(ref)},
  //         now, log, background(fn), shared (SharedEnvironment, optional), lease (ApplyLease, optional),
  //         probe(url) -> { ok, detail } (health check of the live URL, optional) }
  constructor(deps) {
    Object.assign(this, { now: () => Date.now(), sleep: ms => new Promise(r => setTimeout(r, ms)), log: console, background: fn => { fn().catch(e => this.log.error?.(`[auto-deploy] ${e.safe ? e.message : 'unexpected error'}`)); } }, deps);
    this.cfg = deps.config;
    this.inFlight = new Map(); // projectId -> { kind: 'deploy' | 'destroy', promise }: one operation per project
    this.watching = new Set(); // deployment ids whose live URL is being waited for
  }
  // The operator gate as the automatic flow sees it. Managed gates: only the hard stop (INFRA_KILL_SWITCH=on) counts,
  // because the flow opens the kill-switch file and INFRA_APPLY_ENABLED itself, for its own apply/destroy only.
  operatorGate() {
    if (this.cfg.manageGates && this.lease) { const stop = this.lease.hardStop(); return { enabled: !stop, reasons: stop ? [stop] : [], managed: true }; }
    return this.engine.gate();
  }
  withGate(label, fn) { return this.cfg.manageGates && this.lease ? this.lease.with(label, fn) : fn(); }
  sharedAuto() { return Boolean(this.shared && this.cfg.createShared); }
  enabled() { return this.cfg.enabled === true; }
  assertEnabled() { if (!this.enabled()) throw fail('Auto deploy is disabled', 404); }
  link(path) { return `${this.cfg.publicAppUrl}${path}`; }
  cloudUrl(projectId, token) { return this.link(`/cloud?project=${projectId}${token ? `&link=${encodeURIComponent(token)}` : ''}`); }
  autoMode(project) { return project.promote_target === 'eks' && project.promote_approval === 'auto_after_gates'; }

  // Owner emails: pipeline results are the one optional kind (users.notify_pipeline_status); every other kind
  // (confirmation, deployment, destroy, cost) is always sent. Times are shown in the owner's timezone.
  async notifyOwner(project, kind, dedupeKey, message) {
    const contact = await this.ownerContact(project.user_id);
    if (kind === 'pipeline-status' && contact.notifyPipelineStatus === false) return { status: 'OPTED_OUT' };
    const tz = contact.timezone;
    const localized = tz ? { ...message, subject: localizeTimes(message.subject, tz), text: localizeTimes(message.text, tz), html: localizeTimes(message.html, tz) } : message;
    return this.mailer.send({ to: contact.email, kind, dedupeKey, ...localized });
  }
  async ownerContact(userId) {
    if (typeof this.store.userContact === 'function') {
      const contact = await this.store.userContact(userId).catch(() => null);
      if (contact) return contact;
    }
    return { email: await this.store.userEmail(userId).catch(() => null) };
  }
  async notifyAdmins(kind, dedupeKey, message) {
    for (const to of this.cfg.adminEmails) await this.mailer.send({ to, kind, dedupeKey, ...message });
  }
  async audit(projectId, entry) { await this.engine.recordAudit(projectId, { by: 'auto-deploy', ...entry }).catch(() => {}); }

  // ---- status for the Cloud page ------------------------------------------------------------------------------
  async status(project) {
    this.assertEnabled();
    const [execution, deployment, standing] = await Promise.all([this.store.latestExecution(project.id), this.store.currentDeployment(project.id), this.store.confirmation(project.id).catch(() => null)]);
    const gate = gateResult(execution);
    const operator = this.operatorGate();
    const sharedEnvironment = this.shared ? await this.shared.status().catch(() => null) : null;
    const active = deployment?.status === 'ACTIVE';
    return {
      enabled: true, autoMode: this.autoMode(project),
      latestRun: execution ? { id: execution.id, status: execution.status, gatesPassed: gate.passed, reason: gate.passed ? null : gate.reason } : null,
      operatorReady: operator.enabled, costCapSet: this.cfg.maxHourlyCost !== null, maxHourlyCost: this.cfg.maxHourlyCost, ttlHours: this.cfg.ttlHours,
      confirmation: standing && { architecture: standing.architecture, confirmedAt: standing.confirmed_at },
      deployment: deployment && { id: deployment.id, status: deployment.status, architecture: deployment.architecture, estimatedHourlyCost: deployment.estimated_hourly_cost === null ? null : Number(deployment.estimated_hourly_cost), confirmedAt: deployment.confirmed_at, appliedAt: deployment.applied_at, expiresAt: deployment.expires_at, destroyedAt: deployment.destroyed_at, error: deployment.last_error,
        // Never an empty value: an ACTIVE deployment without an address says "pending".
        liveUrl: this.safeLiveUrl(deployment.live_url), liveUrlStatus: this.safeLiveUrl(deployment.live_url) ? 'ready' : active ? 'pending' : null,
        health: active || deployment.health_status ? { status: deployment.health_status || 'pending', checkedAt: deployment.health_checked_at || null, detail: deployment.health_detail || (deployment.live_url ? null : 'waiting for the load balancer address') } : null,
        sharedEnv: deployment.shared_env || null },
      sharedEnvironment,
      progress: deployment ? progressOf({ deployment: { status: deployment.status, sharedEnv: deployment.shared_env || null, liveUrl: this.safeLiveUrl(deployment.live_url), error: deployment.last_error }, sharedEnvironment }) : null,
    };
  }

  // AWS sign-in of every profile a step needs (awsLogin.js); throws a safe error with code AWS_LOGIN_*. kubectl on
  // EKS authenticates with the shared (admin) profile, the project Terraform with INFRA_AWS_PROFILE, Promote with
  // PROMOTE_AWS_PROFILE.
  async checkLogin(kind) {
    if (!this.login) return;
    const p = { deploy: [this.cfg.shared?.profile, this.cfg.infraProfile, this.cfg.promoteProfile], destroy: [this.cfg.shared?.profile, this.cfg.infraProfile] }[kind];
    await this.login.check([...new Set((p || []).filter(Boolean))]);
  }
  // "Action needed" to the administrators (hourly per code), for the problems only an operator can fix.
  async actionNeeded(code, reason, now = this.now()) {
    await this.notifyAdmins('action-needed', `action-needed:${code}:${Math.floor(now / 3600e3)}`, templates.actionNeeded({ code, reason, at: new Date(now) }));
  }
  // A raw provider/CLI sign-in error ("ExpiredToken ...") becomes "AWS sign-in needed: aws login --profile ...".
  friendly(reason, kind = 'deploy') {
    const text = String(reason || '');
    if (/aws login --profile/.test(text)) return text;
    const p = { deploy: [this.cfg.shared?.profile, this.cfg.infraProfile, this.cfg.promoteProfile], destroy: [this.cfg.shared?.profile, this.cfg.infraProfile] }[kind];
    return loginProblem(text, [...new Set((p || []).filter(Boolean))]) || text;
  }

  // ---- after every pipeline run: (c) to the owner; then (a), or the automatic deployment, for auto-mode projects ---
  async onPipelineFinished({ projectId, executionId }) {
    if (!this.enabled()) return null;
    const project = await this.store.projectById(projectId);
    if (!project) return null;
    const execution = await this.store.executionById(executionId);
    if (!execution || execution.project_id !== projectId) return null;
    const gate = gateResult(execution);
    const current = await this.store.currentDeployment(projectId);
    const open = current && OPEN.includes(current.status) ? current : null;
    const promote = execution.promote_result && typeof execution.promote_result === 'object' ? execution.promote_result : null;
    let next = { notified: 'status' };
    if (this.autoMode(project) && gate.passed) {
      if (open) {
        // This run's Promote stage rolled the new image out to the running deployment: record the live URL.
        if (open.status === 'ACTIVE' && promote && SUCCESS.has(promote.status)) this.background(() => this.watchLiveUrl(project, open.id));
      } else {
        next = await this.afterPassingRun(project, execution).catch(e => ({ notified: 'status', skipped: e.safe ? e.message : 'unexpected error' }));
      }
    }
    const deploymentLine = next.started ? `automatic deployment started (architecture confirmed earlier)${next.sharedCreating ? '; shared environment: creating (about 20 to 30 minutes), then the app is deployed' : ''}; you get an email with the live URL when it is ready`
      : next.notified === 'confirm' ? 'waiting for you to confirm the architecture (see the separate email)'
      : next.skipped ? `not deployed: ${next.skipped}`
      : promote ? `${promote.status}${promote.reason ? ` (${promote.reason})` : ''}` : (open ? open.status : null);
    await this.notifyOwner(project, 'pipeline-status', `pipeline:${executionId}`, {
      ...templates.pipelineStatus({
        project, executionId, status: execution.status, outcome: outcomeOf(execution.status, execution.failure_reason), stages: this.stageRows(execution, promote),
        blockedReason: gate.passed ? null : gate.reason, deployment: deploymentLine, liveUrl: this.safeLiveUrl(open?.live_url),
        reportLink: this.link(`/projects/${projectId}/executions/${executionId}/report`),
        needsFix: Array.isArray(execution.needs_fix?.problems) ? execution.needs_fix.problems : [],
      }),
      keep: [this.safeLiveUrl(open?.live_url)].filter(Boolean),
    });
    return next;
  }
  // Visible flow: SAST -> Dependency -> IaC -> DAST -> Promote. The Minikube test deploy ("Deploy") is reported
  // inside the DAST row as "test environment: ready / failed / needs fix".
  // NEEDS_FIX email to the project owner even when auto deploy is off (AUTO_DEPLOY_ENABLED=false): the owner must
  // learn which file to fix. Same template and dedupe key as the pipeline status email.
  async notifyNeedsFix({ projectId, executionId }) {
    const project = await this.store.projectById(projectId);
    const execution = project && await this.store.executionById(executionId);
    if (!execution || execution.project_id !== projectId || execution.status !== 'NEEDS_FIX') return null;
    return this.notifyOwner(project, 'pipeline-status', `pipeline:${executionId}`, templates.pipelineStatus({
      project, executionId, status: execution.status, outcome: outcomeOf(execution.status), stages: this.stageRows(execution),
      blockedReason: execution.failure_reason, reportLink: this.link(`/projects/${projectId}/executions/${executionId}/report`),
      needsFix: Array.isArray(execution.needs_fix?.problems) ? execution.needs_fix.problems : [],
    }));
  }
  stageRows(execution, promote = null) {
    const done = stagesOf(execution);
    const env = testEnvironment(execution);
    const rows = requiredStages().filter(stage => stage !== 'Deploy').map(stage => {
      const result = done.includes(stage) ? 'PASSED' : ['COMPLETED', 'NEEDS_FIX'].includes(execution.status) ? 'NOT RUN' : 'NOT PASSED';
      return { stage, result: stage === 'DAST' ? `${result} (test environment: ${env})` : result };
    });
    if (promote?.status) rows.push({ stage: 'Promote', result: `${promote.status}${promote.reason ? ` (${String(promote.reason).slice(0, 160)})` : ''}` });
    else if (done.includes('Promote')) rows.push({ stage: 'Promote', result: execution.status === 'COMPLETED' ? 'PASSED' : 'FAILED' });
    return rows;
  }

  // A run of an auto-mode project passed every gate and no deployment is open.
  async afterPassingRun(project, execution) {
    const standing = await this.store.confirmation(project.id).catch(() => null);
    if (!standing) return this.requestConfirmation(project, execution);
    const blocked = await this.blocker(project);
    if (blocked) return { notified: 'status', skipped: blocked };
    const reachable = await this.kube.reachable().catch(() => false);
    if (!reachable && !this.sharedAuto()) return { notified: 'status', skipped: SHARED_DOWN };
    const data = await this.engine.analyze(project, principalFor(project.user_id));
    if (data.classification?.result !== 'CONTAINER') return { notified: 'status', skipped: 'the repository needs a manual architecture review' };
    if (architectureKey(data.classification) !== standing.architecture_key) return this.requestConfirmation(project, execution, { data, changedFrom: standing.architecture });
    const r = await this.startDeployment(project, { data, architecture: standing.architecture, executionId: execution.id, via: 'standing-confirmation', userId: project.user_id, automatic: true });
    return { notified: 'status', started: true, deploymentId: r.deploymentId, sharedCreating: !reachable };
  }

  // Sends (a) once per analysed commit + architecture. Analyze reads the repository only (no cloud call); it is not
  // run while the engine holds a plan or infrastructure (so an administrator's manual plan is never overwritten).
  async requestConfirmation(project, execution, { data: analysed = null, changedFrom = null } = {}) {
    let data = analysed;
    if (!data) {
      const current = await this.engine.get(project.id);
      if (!ANALYZABLE.includes(current.status)) return { notified: 'status', skipped: `engine is ${current.status}` };
      data = await this.engine.analyze(project, principalFor(project.user_id));
    }
    if (data.classification?.result !== 'CONTAINER') return { notified: 'status', skipped: 'not a container project' };
    const architecture = data.classification.architecture;
    const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'confirm', binding: `${data.commit}:${architecture}` });
    const est = estimate({ classification: data.classification });
    await this.notifyOwner(project, 'confirm', `confirm:${project.id}:${data.commit}:${architecture}`, templates.confirmArchitecture({
      project, architecture, components: (data.classification.components || []).map(c => c.name), estimate: est.perHour, ttlHours: this.cfg.ttlHours, link: this.cloudUrl(project.id, token), changedFrom,
    }));
    return { notified: 'confirm', executionId: execution.id };
  }

  // Why no deployment can start for this project right now (null = nothing blocks it). Shared by confirm() and the
  // automatic start, so both apply exactly the same checks.
  async blocker(project) {
    const operator = this.operatorGate();
    if (!operator.enabled) return `Automatic deployment is disabled by the operator (${operator.reasons.join('; ')})`;
    const cap = withinCap({ perHour: 0, unknown: [] }, this.cfg.maxHourlyCost);
    if (!cap.ok) return cap.reason;
    if (this.inFlight.has(project.id)) return 'An operation for this project is already running';
    const open = await this.store.currentDeployment(project.id);
    if (open && OPEN.includes(open.status)) return `This project already has a deployment (${open.status}); destroy it first`;
    // Never overwrite a plan or infrastructure that the administrator manages through the manual path.
    const engineState = (await this.engine.get(project.id)).status;
    if (!ANALYZABLE.includes(engineState)) return `The project infrastructure is ${engineState} (managed manually); auto deploy is available again once it is destroyed`;
    return null;
  }

  // ---- owner confirms (button: no token; emailed link: token) -------------------------------------------------
  async confirm(project, userId, { token = null, architecture: chosen } = {}) {
    this.assertEnabled();
    if (project.user_id !== userId) throw fail('Project not found', 404, 'NOT_OWNER'); // only the owner confirms
    if (!this.autoMode(project)) throw fail('Auto deploy needs Promote target "eks" with approval "auto_after_gates" for this project', 409, 'RUN_NOT_ELIGIBLE');
    const execution = await this.store.latestExecution(project.id);
    const gate = gateResult(execution);
    if (!gate.passed) throw fail(`Cannot confirm: ${gate.reason}. Fix the findings and run the pipeline again.`, 409, 'RUN_NOT_ELIGIBLE');
    const blocked = await this.blocker(project);
    if (blocked) throw fail(blocked, 409, /^INFRA_MAX_HOURLY_COST/.test(blocked) ? 'COST_CAP' : undefined);
    const data = await this.engine.analyze(project, principalFor(project.user_id));
    if (data.classification?.result !== 'CONTAINER') throw fail('This repository needs a manual architecture review; auto deploy supports container projects only');
    const architecture = chosen || data.classification.architecture;
    if (!this.sharedAuto() && !(await this.kube.reachable().catch(() => false))) return this.waitForSharedEnvironment(project, { data, architecture });
    return this.startDeployment(project, { data, architecture, executionId: gate.executionId, via: token ? 'email-link' : 'cloud-page', userId, token });
  }

  // The owner confirmed but the shared EKS environment is not running. Nothing is applied and the link is not used
  // up. The confirmation is remembered, so the next push that passes every gate deploys once the environment runs;
  // the owner gets one email per commit and architecture saying so. Answers 409 SHARED_ENV_DOWN.
  async waitForSharedEnvironment(project, { data, architecture }) {
    await this.store.saveConfirmation({ projectId: project.id, userId: project.user_id, architecture, architectureKey: architectureKey(data.classification) })
      .catch(() => this.log.error?.('[auto-deploy] could not store the architecture confirmation (is migration 028 applied?)'));
    await this.audit(project.id, { action: 'auto-waiting', architecture, reason: SHARED_DOWN });
    await this.notifyOwner(project, 'deployment-waiting', `waiting:${project.id}:${data.commit}:${architecture}`, templates.deploymentWaiting({ project, architecture, cloudUrl: this.cloudUrl(project.id) }))
      .catch(() => this.log.error?.('[auto-deploy] could not send the waiting email'));
    throw fail(SHARED_DOWN, 409, 'SHARED_ENV_DOWN');
  }

  // engine confirm -> (owner confirmations: remember it for later runs) -> deployment row (limits) -> deploy job
  async startDeployment(project, { data, architecture, executionId, via, userId, token = null, automatic = false }) {
    const principal = principalFor(project.user_id);
    if (token) await this.links.consume(token, userId, { action: 'confirm', projectId: project.id, currentBinding: `${data.commit}:${architecture}` });
    const key = architectureKey(data.classification);
    const confirmed = await this.engine.confirm(project, principal, { architecture });
    if (confirmed.status !== 'CONFIRMED') throw fail(`The architecture needs a manual review (${confirmed.status})`);
    if (!automatic) {
      await this.store.saveConfirmation({ projectId: project.id, userId: project.user_id, architecture, architectureKey: key })
        .catch(() => this.log.error?.('[auto-deploy] could not store the architecture confirmation (is migration 028 applied?)'));
    }
    const created = await this.store.createDeployment({
      projectId: project.id, userId: project.user_id, architecture, sourceExecutionId: executionId,
      expiresAt: new Date(this.now() + this.cfg.ttlHours * 3600 * 1000).toISOString(), maxActive: this.cfg.maxActive, maxPerUser: this.cfg.maxPerUser,
    });
    if (!created.ok) throw fail(created.reason);
    await this.audit(project.id, { action: 'auto-confirm', userId, architecture, executionId, via });
    const job = this.deploy(project, created.deployment, executionId, { automatic }).finally(() => this.inFlight.delete(project.id));
    this.inFlight.set(project.id, { kind: 'deploy', promise: job });
    this.background(() => job);
    return { status: 'DEPLOYING', deploymentId: created.deployment.id };
  }

  // Shared environment first (created or resumed when missing; reused when running).
  async ensureShared(project, deployment) {
    const r = await this.shared.ensure({
      until: deployment.expires_at,
      onCreating: async () => {
        await this.store.updateDeployment(deployment.id, { shared_env: 'creating' });
        await this.audit(project.id, { action: 'auto-shared-env', result: 'CREATING' });
        await this.notifyOwner(project, 'shared-creating', `shared-creating:${deployment.id}`, templates.sharedCreating({ project, hourly: this.cfg.sharedHourlyCost }));
      },
    });
    await this.store.updateDeployment(deployment.id, { shared_env: r.reused ? 'running' : 'created' });
    await this.audit(project.id, { action: 'auto-shared-env', result: r.reused ? 'REUSED' : 'CREATED' });
    return r;
  }

  // (shared environment) -> plan -> cost cap -> system approval -> apply -> promote
  async deploy(project, deployment, executionId, { automatic = false } = {}) {
    const principal = principalFor(project.user_id), id = deployment.id;
    // Fail fast on an expired sign-in, before anything is planned or created.
    try { await this.checkLogin('deploy'); }
    catch (e) {
      const reason = e.safe ? e.message : 'could not check the AWS sign-in; nothing was changed';
      await this.actionNeeded(e.code || 'AWS_LOGIN_UNCHECKED', reason);
      return this.refuse(project, id, reason, automatic);
    }
    if (this.sharedAuto()) {
      try { await this.ensureShared(project, deployment); }
      catch (e) {
        const reason = e.safe ? e.message : 'the shared EKS environment could not be created';
        if (ACTION_CODES.has(e.code)) await this.actionNeeded(e.code, reason);
        else if (e.code === 'SHARED_ENV_FAILED') await this.notifyAdmins('shared-failed', `shared-failed:${id}`, templates.sharedFailed({ reason, at: new Date(this.now()) }));
        return this.refuse(project, id, reason, automatic);
      }
    }
    let data;
    try { data = await this.engine.plan(project, principal); }
    catch (e) { return this.refuse(project, id, e.safe ? e.message : 'planning failed; nothing applied', automatic); }
    const est = estimate({ summary: data.plan.summary, classification: data.classification });
    // A shared environment that this flow created is counted in the cap (it runs for the automatic deployments).
    const sharedCost = this.shared && (await this.shared.status().catch(() => null))?.createdByAutoDeploy ? this.cfg.sharedHourlyCost : 0;
    const cap = withinCap({ ...est, perHour: est.perHour === null ? null : est.perHour + sharedCost }, this.cfg.maxHourlyCost);
    await this.store.updateDeployment(id, { plan_hash: data.plan.hash, estimated_hourly_cost: est.perHour });
    if (!cap.ok) return this.refuse(project, id, cap.reason, automatic);
    const reason = 'owner confirmed architecture + gates passed';
    await this.audit(project.id, { action: 'auto-approve', userId: project.user_id, planHash: data.plan.hash, reason, executionId, estimatedHourlyCost: est.perHour, resources: data.plan.summary.length });
    try { await this.engine.approve(project, principal, { hash: data.plan.hash, approvedBy: `owner confirmed architecture and gates passed (execution ${executionId})` }); }
    catch (e) { return this.refuse(project, id, e.safe ? e.message : 'approval failed; nothing applied', automatic); }
    const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'destroy', binding: `plan:${data.plan.hash}` });
    const fresh = await this.store.deploymentById(id);
    await this.notifyOwner(project, 'started', `started:${id}`, templates.deploymentStarted({ project, expiresAt: fresh.expires_at, destroyLink: this.cloudUrl(project.id, token), cloudUrl: this.cloudUrl(project.id), estimate: est.perHour, automatic, sharedEnv: fresh.shared_env, sharedHourly: sharedCost || null }));
    try { data = await this.withGate('apply', () => this.engine.apply(project, principal)); }
    catch (e) { return this.applyFailed(project, id, e); }
    await this.store.updateDeployment(id, { status: 'ACTIVE', applied_at: new Date(this.now()).toISOString(), last_error: null, health_status: 'pending' });
    await this.audit(project.id, { action: 'auto-apply', result: 'APPLIED', planHash: data.applied?.planHash || null });
    const promoted = await this.promoteLatest(project, id);
    if (promoted && SUCCESS.has(promoted.status)) this.background(() => this.watchLiveUrl(project, id));
    return this.store.deploymentById(id);
  }

  async refuse(project, id, rawReason, automatic = false) {
    const reason = this.friendly(rawReason);
    await this.store.updateDeployment(id, { status: 'REFUSED', last_error: reason.slice(0, 400) });
    await this.audit(project.id, { action: 'auto-deploy-refused', reason: reason.slice(0, 400) });
    await this.notifyOwner(project, 'refused', `refused:${id}`, templates.deploymentRefused({ project, reason, automatic }));
    return this.store.deploymentById(id);
  }

  // Any apply failure: run the engine's existing recovery destroy (scoped to what the failed apply created: in the
  // saved state AND in the approved plan), approved by the system for the same owner, then email the owner. If the
  // recovery does not complete, the deployment stays DESTROY_FAILED and the owner and the administrator are told.
  async applyFailed(project, id, error) {
    const reason = this.friendly(error?.safe ? error.message : 'apply failed');
    await this.store.updateDeployment(id, { status: 'DESTROYING', destroy_reason: 'recovery', last_error: reason.slice(0, 400) });
    await this.audit(project.id, { action: 'auto-apply', result: 'FAILED', error: reason.slice(0, 400) });
    let recovered = false;
    try {
      await this.engineDestroy(project, 'recovery');
      recovered = true;
      await this.store.updateDeployment(id, { status: 'DESTROYED', destroyed_at: new Date(this.now()).toISOString() });
      await this.audit(project.id, { action: 'auto-recovery-destroy', result: 'DESTROYED' });
    } catch (e) {
      await this.store.updateDeployment(id, { status: 'DESTROY_FAILED', last_error: `recovery destroy failed: ${e.safe ? e.message : 'unexpected error'}`.slice(0, 400) });
      await this.audit(project.id, { action: 'auto-recovery-destroy', result: 'FAILED', error: e.safe ? e.message.slice(0, 300) : 'unexpected error' });
    }
    const message = templates.applyFailed({ project, at: new Date(this.now()), recovered });
    await this.notifyOwner(project, 'apply-failed', `apply-failed:${id}`, message);
    if (!recovered) await this.notifyAdmins('apply-failed', `apply-failed:${id}`, message);
    return this.store.deploymentById(id);
  }

  // destroy-plan -> system approval of the exact destroy hash -> destroy (all engine gates apply: INFRA_APPLY_ENABLED,
  // kill switch, protected projects, destroy allowlist). Nothing to destroy is not an error (idempotent).
  async engineDestroy(project, by) {
    const principal = principalFor(project.user_id);
    const current = await this.engine.get(project.id);
    if (!['APPLIED', 'AWAITING_DESTROY_APPROVAL', 'NEEDS_OPERATOR_REVIEW'].includes(current.status)) return { status: current.status, skipped: true };
    const planned = await this.engine.destroyPlan(project, principal);
    await this.audit(project.id, { action: 'auto-approve-destroy', planHash: planned.destroyPlan.hash, reason: `destroy requested by ${by}`, resources: planned.destroyPlan.summary.length });
    await this.engine.approve(project, principal, { hash: planned.destroyPlan.hash, kind: 'destroy', approvedBy: `auto deploy destroy requested by ${by}` });
    return this.withGate('destroy', () => this.engine.destroy(project, principal));
  }

  // The binding of destroy links: the hash of the plan that is applied now.
  async currentPlanHash(projectId) {
    const dep = await this.store.currentDeployment(projectId);
    if (dep && OPEN.includes(dep.status) && dep.plan_hash) return dep.plan_hash;
    return (await this.engine.get(projectId)).applied?.planHash || 'none';
  }

  // ---- destroy (owner, admin, auto-destroy timer) -------------------------------------------------------------
  // Order: project Services (wait until their load balancers are gone) -> project namespace -> engine destroy.
  // Idempotent: a project with nothing left returns DESTROYED without doing anything; a running destroy is joined.
  async destroy(project, { by, actorId = null }) {
    this.assertEnabled();
    if (!['owner', 'admin', 'ttl'].includes(by)) throw fail('Invalid destroy request', 400);
    const running = this.inFlight.get(project.id);
    if (running) {
      if (running.kind === 'destroy') return running.promise;
      throw fail('The deployment is still being created; destroy it when it is ACTIVE (or let the timer remove it)');
    }
    const promise = this.runDestroy(project, by, actorId).finally(() => this.inFlight.delete(project.id));
    this.inFlight.set(project.id, { kind: 'destroy', promise });
    return promise;
  }

  async runDestroy(project, by, actorId) {
    const dep = await this.store.currentDeployment(project.id);
    const open = dep && OPEN.includes(dep.status) ? dep : null;
    const engineState = (await this.engine.get(project.id)).status;
    const engineHasResources = ['APPLIED', 'AWAITING_DESTROY_APPROVAL', 'NEEDS_OPERATOR_REVIEW'].includes(engineState);
    if (!open && !engineHasResources) return { status: 'DESTROYED', alreadyDestroyed: true };
    if (open) await this.store.updateDeployment(open.id, { status: 'DESTROYING', destroy_reason: by });
    await this.audit(project.id, { action: 'auto-destroy-start', by, actorId });
    try {
      await this.checkLogin('destroy'); // nothing is touched while a sign-in is missing
      const ns = namespaceFor(project.id);
      await this.kube.removeServices(ns); // returns only when the project's load balancers are gone
      await this.kube.removeNamespace(ns);
      await this.engineDestroy(project, by);
      const at = new Date(this.now()).toISOString();
      if (open) await this.store.updateDeployment(open.id, { status: 'DESTROYED', destroyed_at: at, last_error: null });
      await this.audit(project.id, { action: 'auto-destroy', result: 'DESTROYED', by, actorId });
      await this.notifyOwner(project, 'destroyed', `destroyed:${open ? open.id : `p${project.id}-${at}`}`, templates.destroyed({ project, reason: by, at, standing: this.autoMode(project) && Boolean(await this.store.confirmation(project.id).catch(() => null)) }));
      return { status: 'DESTROYED' };
    } catch (e) {
      const reason = this.friendly(e.safe ? e.message : 'unexpected error', 'destroy');
      // A sign-in problem: stay DESTROYING, so the timer retries it once the operator signed in again (the destroy
      // plan is delete-only and idempotent). Anything else: DESTROY_FAILED.
      const retry = LOGIN_CODES.has(e.code) || /AWS sign-in needed/.test(reason);
      if (open) await this.store.updateDeployment(open.id, { status: retry ? 'DESTROYING' : 'DESTROY_FAILED', last_error: reason.slice(0, 400) });
      await this.audit(project.id, { action: 'auto-destroy', result: retry ? 'WAITING_FOR_SIGN_IN' : 'FAILED', by, actorId, error: reason.slice(0, 300) });
      const message = templates.destroyFailed({ project, at: new Date(this.now()), reason, retry });
      const key = `destroy-failed:${open ? open.id : project.id}:${Math.floor(this.now() / 3600e3)}`;
      await this.notifyOwner(project, 'destroy-failed', key, message);
      await this.notifyAdmins('destroy-failed', key, message);
      throw fail(`Destroy failed: ${reason}. The administrator has been notified.`, 502);
    }
  }

  // ---- timers: re-armed from the database on every start, then checked every AUTO_DEPLOY_SWEEP_SECONDS -----------
  // At startup, before anything else: put the kill switch back if a lease was interrupted (crash, kill), and mark an
  // interrupted shared-environment creation as resumable. Runs even when auto deploy is disabled.
  recoverAtStartup() {
    const out = {};
    try {
      out.lease = this.lease?.recover() || null;
      if (this.lease && this.enabled() && this.cfg.manageGates && this.lease.ensureResting()) this.log.error?.('[auto-deploy] kill-switch file created (resting state; lifted only during automatic applies and destroys)');
    } catch (e) { this.log.error?.('[auto-deploy] could not restore the kill switch; applies stay refused while the lease journal exists'); }
    try { this.shared?.recover(); } catch { /* the state file is unreadable: ensure() starts from plan */ }
    return out;
  }
  start() {
    this.recoverAtStartup();
    if (!this.enabled() || this.timer) return;
    this.bootTime = this.now();
    const tick = () => this.sweep().catch(e => this.log.error?.(`[auto-deploy] sweep failed: ${e.safe ? e.message : 'unexpected error'}`));
    tick();
    this.timer = setInterval(tick, this.cfg.sweepSeconds * 1000);
    this.timer.unref?.();
  }
  stop() { clearInterval(this.timer); this.timer = null; }

  async sweep() {
    if (!this.enabled()) return;
    this.bootTime ??= this.now();
    const now = this.now();
    for (const d of await this.store.openDeployments()) {
      const project = await this.store.projectById(d.project_id);
      if (!project || this.inFlight.has(d.project_id)) continue;
      const expires = Date.parse(d.expires_at);
      if (d.status === 'ACTIVE' && !d.warned_at && now >= expires - this.cfg.warnMinutes * 60e3 && now < expires) {
        const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'destroy', binding: `plan:${d.plan_hash}` });
        await this.notifyOwner(project, 'ttl-warning', `ttl-warning:${d.id}`, templates.ttlWarning({ project, expiresAt: d.expires_at, destroyLink: this.cloudUrl(project.id, token) }));
        await this.store.updateDeployment(d.id, { warned_at: new Date(now).toISOString() });
      }
      if (d.status === 'DEPLOYING') { await this.resumeDeploying(project, d); continue; }
      if (d.status === 'ACTIVE' && !d.live_url && !this.watching.has(d.id) && now < expires) this.background(() => this.watchLiveUrl(project, d.id));
      if ((d.status === 'ACTIVE' && now >= expires) || d.status === 'DESTROYING') {
        // Expired, or a destroy interrupted by a restart: destroy again (idempotent).
        await this.destroy(project, { by: d.status === 'DESTROYING' && d.destroy_reason && d.destroy_reason !== 'recovery' ? d.destroy_reason : 'ttl' }).catch(() => {});
      }
    }
    await this.checkIdle(now);
    if (this.shared) {
      const r = await this.shared.sweep({ open: (await this.store.openDeployments()).length }).catch(e => ({ destroyed: false, error: e.safe ? e.message : 'unexpected error' }));
      if (r && r.destroyed === false) {
        if (ACTION_CODES.has(r.code)) await this.actionNeeded(r.code, `the shared EKS environment is due to be destroyed but cannot be: ${r.error}`, now);
        else await this.notifyAdmins('shared-destroy-failed', `shared-destroy-failed:${Math.floor(now / 3600e3)}`, templates.sharedFailed({ reason: `destroy failed: ${r.error}`, at: new Date(now) }));
      }
    }
  }

  // A DEPLOYING row with no job in this process means the backend restarted during a deployment.
  async resumeDeploying(project, d) {
    const engineState = (await this.engine.get(project.id)).status;
    if (engineState === 'APPLIED') {
      await this.store.updateDeployment(d.id, { status: 'ACTIVE', applied_at: new Date(this.now()).toISOString() });
      await this.audit(project.id, { action: 'auto-resume', result: 'ACTIVE' });
    } else if (engineState === 'NEEDS_OPERATOR_REVIEW') {
      await this.applyFailed(project, d.id, fail('apply was interrupted (backend restart)'));
    } else if (d.shared_env === 'creating' && this.sharedAuto() && !['APPLYING', 'DESTROYING'].includes(engineState)) {
      // Interrupted while the shared environment was being created: nothing of the project was applied; resume.
      await this.audit(project.id, { action: 'auto-resume', result: 'SHARED_ENV' });
      const job = this.deploy(project, d, d.source_execution_id, { automatic: true }).finally(() => this.inFlight.delete(project.id));
      this.inFlight.set(project.id, { kind: 'deploy', promise: job });
      this.background(() => job);
    } else if (!['APPLYING', 'DESTROYING'].includes(engineState)) {
      await this.store.updateDeployment(d.id, { status: 'REFUSED', last_error: 'interrupted by a backend restart before anything was applied; confirm again' });
    }
  }

  // (e) admin cost warning: the shared environment is reachable but has had no open project deployment for 2 hours.
  async checkIdle(now) {
    if (!this.cfg.adminEmails.length || (await this.store.openDeployments()).length) return;
    const since = Math.max(this.bootTime, Date.parse((await this.store.lastClosedAt()) || 0) || 0);
    if (now - since < this.cfg.idleAdminHours * 3600e3) return;
    if (!(await this.kube.reachable().catch(() => false))) return;
    const idleSince = new Date(since).toISOString();
    await this.notifyAdmins('admin-idle', `idle:${idleSince}`, templates.adminIdle({ idleSince, hours: this.cfg.idleAdminHours }));
  }

  // A load-balancer URL that may go into an email and the API: http://host[:port], nothing else, and never one that
  // contains the AWS account ID.
  safeLiveUrl(url) {
    const u = String(url || '').toLowerCase().replace(/\/+$/, '');
    if (!LIVE_URL.test(u)) return null;
    if (this.cfg.account && u.includes(this.cfg.account)) return null;
    return u;
  }

  // After a successful Promote: wait (up to AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS) until the project's LoadBalancer
  // Service has an address, store it on the deployment and send the "deployment ready" email once per deployment.
  watchLiveUrl(project, id) {
    if (this.watching.has(id)) return Promise.resolve(null);
    this.watching.add(id);
    return this.runWatch(project, id).finally(() => this.watching.delete(id));
  }
  // Health of the live URL (GET <url><PROMOTE_HEALTH_PATH>): { ok, detail }.
  async checkHealth(url) {
    const probe = this.probe || defaultProbe;
    const target = `${url}${this.cfg.healthPath || '/'}`;
    const r = await probe(target).catch(e => ({ ok: false, detail: e.safe ? e.message : 'no response' }));
    return { ok: Boolean(r?.ok), detail: String(r?.detail || (r?.ok ? 'OK' : 'no response')).replace(/https?:\/\/\S+/g, '').slice(0, 200) };
  }
  async runWatch(project, id) {
    const ns = namespaceFor(project.id), deadline = this.now() + this.cfg.liveUrlWaitSeconds * 1000;
    let url = null, d = null;
    for (;;) {
      d = await this.store.deploymentById(id);
      if (!d || d.status !== 'ACTIVE') return null;
      url = this.safeLiveUrl(await Promise.resolve().then(() => this.kube.liveUrl(ns)).catch(() => null));
      if (url || this.now() >= deadline) break;
      await this.sleep(15000);
    }
    if (!url) {
      await this.store.updateDeployment(id, { health_status: 'pending', health_detail: 'waiting for the load balancer address' });
      await this.audit(project.id, { action: 'auto-live-url', result: 'WAITING', reason: 'the load balancer has no address yet' });
      return null;
    }
    if (d.live_url !== url) await this.store.updateDeployment(id, { live_url: url });
    const health = await this.checkHealth(url);
    await this.store.updateDeployment(id, { health_status: health.ok ? 'healthy' : 'unhealthy', health_checked_at: new Date(this.now()).toISOString(), health_detail: health.detail });
    await this.audit(project.id, { action: 'auto-live-url', result: 'READY', health: health.ok ? 'healthy' : 'unhealthy' });
    const { token } = await this.links.issue({ userId: project.user_id, projectId: project.id, action: 'destroy', binding: `plan:${d.plan_hash}` });
    await this.notifyOwner(project, 'ready', `ready:${id}`, {
      ...templates.deploymentReady({ project, liveUrl: url, health: { ok: health.ok, detail: health.detail, path: this.cfg.healthPath || '/' }, expiresAt: d.expires_at, destroyLink: this.cloudUrl(project.id, token), cloudUrl: this.cloudUrl(project.id) }),
      keep: [url],
    });
    return url;
  }

  // Promote the image of the latest run that passed every gate, if that image is still present locally.
  async promoteLatest(project, id) {
    const run = await this.store.latestPassingRun(project.id);
    if (!run || !gateResult(run).passed || !/^[a-f0-9]{40}$/.test(run.source_commit || '') || !run.image_tag) {
      await this.audit(project.id, { action: 'auto-promote', result: 'WAITING', reason: 'no passing run with a recorded commit and image; the next passing run promotes' });
      return null;
    }
    // A multi-component run (three-tier) records one image per component, comma separated: cloudsentinel-p<id>-<component>:<tag>.
    const refs = String(run.image_tag).split(',').map(r => r.trim()).filter(Boolean);
    const ids = await Promise.all(refs.map(r => this.images.localId(r).catch(() => null)));
    const localImageId = ids[0];
    if (!localImageId || ids.some(id => !id)) {
      await this.audit(project.id, { action: 'auto-promote', result: 'WAITING', executionId: run.id, reason: 'the image of the latest passing run is no longer present locally; the next passing run promotes' });
      return null;
    }
    let imageIds;
    if (refs.length > 1) {
      imageIds = {};
      refs.forEach((r, i) => { const m = /^cloudsentinel-p\d+-(frontend|backend):/.exec(r); if (m) imageIds[m[1]] = ids[i]; });
    }
    const result = await this.promote({ project, run, localImageId, ...(imageIds ? { imageIds } : {}) }).catch(e => ({ status: 'FAILED', reason: e.safe ? e.message : 'promote failed' }));
    await this.audit(project.id, { action: 'auto-promote', result: result?.status || 'UNKNOWN', executionId: run.id });
    return result;
  }
}

module.exports = { AutoDeploy, gateResult, testEnvironment, principalFor, architectureKey, progressOf, OPEN, STEPS };
