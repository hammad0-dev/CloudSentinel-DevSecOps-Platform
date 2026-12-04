'use strict';
// CloudSentinel - "Promote to EKS" pipeline stage (Module 8). Runs after DAST, only when every earlier stage passed.
//
//   earlier stages passed? -> promote_target=eks? -> infrastructure APPLIED? (else analyze/confirm/plan/allowlist and
//   stop for manual approval, or approve the exact plan hash and apply when approval=auto_after_gates) -> target
//   cluster reachable? -> tag the staging image with the commit SHA -> push with the scoped profile (never overwrite a
//   tag) -> server-side dry run (Kyverno) -> apply the generated EKS manifests -> rollout status -> port-forward
//   health check -> on failure: kubectl rollout undo, stage FAILED.
//
// Terraform (through services/eksWorkloadEngine.js and all of its gates) provisions infrastructure only; pods are
// rolled out from the generated Kubernetes manifests. Kube context, registry, account and region come from the
// environment (PROMOTE_*), never from repository text. Every step is appended to the project's audit.jsonl.
// Nothing here prints or stores credentials: the registry password goes from `aws ecr get-login-password` to
// `docker login --password-stdin` in memory, with a private, temporary DOCKER_CONFIG.

const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const http = require('node:http');
const { spawn } = require('node:child_process');
const W = require('./eksWorkload');

const STATUS = Object.freeze({
  PROMOTED: 'PROMOTED', ALREADY_PROMOTED: 'ALREADY_PROMOTED', APPROVAL_REQUIRED: 'APPROVAL_REQUIRED',
  NEEDS_REVIEW: 'NEEDS_REVIEW', SKIPPED: 'SKIPPED', NOT_RUN: 'NOT_RUN', FAILED: 'FAILED',
});
const SUCCESS = new Set([STATUS.PROMOTED, STATUS.ALREADY_PROMOTED]);
const BASE_STAGES = ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'];
const BUSY = ['APPLYING', 'DESTROYING', 'NEEDS_OPERATOR_REVIEW', 'AWAITING_DESTROY_APPROVAL', 'DESTROYED'];
const safeMsg = e => (e && e.safe ? e.message : 'unexpected error').slice(0, 400);
const promoteError = (message, code) => Object.assign(new Error(message), { safe: true, code });

function requiredStages(env = process.env) { return env.DAST_ACTIVE_ENABLED === 'true' ? [...BASE_STAGES, 'Active DAST'] : [...BASE_STAGES]; }

function settingsFrom(row) {
  return {
    target: row && row.promote_target === 'eks' ? 'eks' : 'none',
    approval: row && row.promote_approval === 'auto_after_gates' ? 'auto_after_gates' : 'manual',
  };
}

// Target configuration from the environment only. Any problem means "target unavailable" (the stage is skipped).
function targetConfig(env = process.env) {
  const c = {
    context: env.PROMOTE_KUBE_CONTEXT || '', registry: env.PROMOTE_REGISTRY || '', account: env.PROMOTE_AWS_ACCOUNT || '',
    region: env.PROMOTE_AWS_REGION || '', profile: env.PROMOTE_AWS_PROFILE || env.INFRA_AWS_PROFILE || 'cloudsentinel-dev',
    rolloutTimeoutSeconds: Number(env.PROMOTE_ROLLOUT_TIMEOUT_SECONDS || 180), healthPath: env.PROMOTE_HEALTH_PATH || '/',
  };
  const problems = [];
  if (!/^[A-Za-z0-9._@:-]{1,100}$/.test(c.context)) problems.push('PROMOTE_KUBE_CONTEXT not set');
  if (c.account !== W.ACCOUNT) problems.push(`PROMOTE_AWS_ACCOUNT must be the approved account ${W.ACCOUNT}`);
  if (c.region !== W.REGION) problems.push(`PROMOTE_AWS_REGION must be ${W.REGION}`);
  if (c.registry !== `${c.account}.dkr.ecr.${c.region}.amazonaws.com`) problems.push('PROMOTE_REGISTRY must be the ECR registry of that account and region');
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(c.profile)) problems.push('invalid PROMOTE_AWS_PROFILE');
  if (!Number.isInteger(c.rolloutTimeoutSeconds) || c.rolloutTimeoutSeconds < 30 || c.rolloutTimeoutSeconds > 900) problems.push('PROMOTE_ROLLOUT_TIMEOUT_SECONDS must be 30-900');
  if (!/^\/[A-Za-z0-9._~\/-]{0,100}$/.test(c.healthPath)) problems.push('invalid PROMOTE_HEALTH_PATH');
  return { ...c, problems };
}

// ---- infrastructure: APPLIED, or generate + plan + allowlist, then manual stop or gate-approved apply -------------
const SHARED_DOWN = 'shared EKS environment not running';
const sharedDown = e => /shared EKS environment is not running/i.test(e?.message || '');

async function ensureInfrastructure({ project, settings, engine, principal, executionId, audit, result, autoDeploy = false, kube = {} }) {
  let data = await engine.get(project.id);
  if (data.status === 'APPLIED' && data.outputs) return { data };
  // Auto deploy on (services/autoDeploy, the default): with auto_after_gates the stage never plans or applies by
  // itself. The owner confirms the architecture once; after that the auto-deploy service creates the infrastructure
  // when a run passes, then rolls this run's image out. AUTO_DEPLOY_ENABLED=false: unchanged behaviour below.
  // autoDeploy: false | true | { confirmed: boolean }
  if (autoDeploy && settings.approval === 'auto_after_gates' && (!BUSY.includes(data.status) || data.status === 'DESTROYED')) {
    if (!(await Promise.resolve().then(() => kube.reachable()).catch(() => false))) return { stop: [STATUS.SKIPPED, SHARED_DOWN] };
    if (autoDeploy.confirmed) return { stop: [STATUS.SKIPPED, 'auto deploy: the architecture was confirmed earlier, so the project infrastructure is created automatically after this run and this image is rolled out when it is ready'] };
    return { stop: [STATUS.APPROVAL_REQUIRED, 'auto deploy: the project owner must confirm the architecture once (email or Cloud page)'] };
  }
  if (BUSY.includes(data.status)) return { stop: [STATUS.NEEDS_REVIEW, `infrastructure is ${data.status}; a human must review it`] };
  const reusable = data.status === 'AWAITING_APPROVAL' && data.plan && Date.parse(data.plan.expiresAt) > Date.now() && !data.approval;
  if (!reusable) {
    data = await engine.analyze(project, principal);
    if (data.classification?.result !== 'CONTAINER') return { stop: [STATUS.NEEDS_REVIEW, `architecture needs human confirmation (${data.classification?.result || 'unknown'})`] };
    data = await engine.confirm(project, principal, {});
    if (data.status !== 'CONFIRMED') return { stop: [STATUS.NEEDS_REVIEW, `architecture needs human confirmation (${data.status})`] };
    try { data = await engine.plan(project, principal); }
    catch (e) {
      if (/^Plan rejected:/.test(e.message || '')) return { stop: [STATUS.NEEDS_REVIEW, `allowlist rejected the plan (${e.message}); a human must review it`] };
      if (sharedDown(e)) return { stop: [STATUS.SKIPPED, SHARED_DOWN] }; // never fail the pipeline for that
      return { stop: [STATUS.FAILED, `infrastructure plan failed: ${safeMsg(e)}`] };
    }
  }
  result.plan = { hash: data.plan.hash, resources: data.plan.summary.map(r => ({ actions: r.actions, type: r.type, address: r.address })), allowlist: 'ACCEPTED', expiresAt: data.plan.expiresAt };
  if (settings.approval !== 'auto_after_gates') {
    await audit({ action: 'promote-infrastructure-approval-required', planHash: data.plan.hash, resources: data.plan.summary.length });
    return { stop: [STATUS.APPROVAL_REQUIRED, 'infrastructure approval required'] };
  }
  const gate = engine.gate();
  if (!gate.enabled) return { stop: [STATUS.NEEDS_REVIEW, `automatic approval blocked: ${gate.reasons.join('; ')}`] };
  await engine.approve(project, principal, { hash: data.plan.hash, approvedBy: `pipeline gates (execution ${executionId})` });
  result.approvedBy = 'pipeline gates';
  try { data = await engine.apply(project, principal); }
  catch (e) { return { stop: [STATUS.FAILED, `infrastructure apply failed: ${safeMsg(e)}`] }; }
  return { data };
}

// ---- the stage ---------------------------------------------------------------------------------------------------
// ctx: { project, executionId, settings, stagesCompleted, earlierFailed, image: { localImageId, sourceCommit } }
// deps: { engine, kube, registry, audit(entry), config, required }
async function promote(ctx, deps) {
  const { project, executionId, settings = settingsFrom(null), stagesCompleted = [], earlierFailed = false, image = {}, autoDeploy = false } = ctx;
  const result = { stage: 'Promote', target: settings.target, approval: settings.approval, startedAt: new Date().toISOString(), steps: [] };
  const audit = entry => deps.audit({ executionId, by: `pipeline:execution-${executionId}`, ...entry }).catch(() => {});
  const done = async (status, reason, extra = {}) => {
    const finishedAt = new Date().toISOString();
    Object.assign(result, extra, { status, reason, finishedAt, durationMs: Math.max(0, Date.parse(finishedAt) - Date.parse(result.startedAt)) });
    await audit({ action: 'promote-result', result: status, reason, tag: result.tag || null, approvedBy: result.approvedBy || null });
    return result;
  };
  const step = (name, outcome, detail) => result.steps.push({ name, outcome, ...(detail ? { detail: String(detail).slice(0, 300) } : {}), at: new Date().toISOString() });

  if (settings.target !== 'eks') return { stage: 'Promote', status: 'NOT_CONFIGURED' }; // existing behaviour, nothing recorded
  const required = deps.required || requiredStages();
  const missing = required.filter(s => !stagesCompleted.includes(s));
  if (earlierFailed || missing.length) return done(STATUS.NOT_RUN, `earlier stage did not pass: ${[...new Set(missing.map(s => (s === 'Deploy' ? 'DAST (test environment)' : s)))].join(', ') || 'pipeline failed'}`);
  if (!/^[a-f0-9]{40}$/.test(image.sourceCommit || '') || !/^sha256:[a-f0-9]{64}$/.test(image.localImageId || '')) return done(STATUS.FAILED, 'staging image identity (commit SHA and image ID) missing');
  const cfg = deps.config;
  if (cfg.problems.length) return done(STATUS.SKIPPED, `target unavailable: ${cfg.problems.join('; ')}`);
  await audit({ action: 'promote-start', commit: image.sourceCommit, image: image.localImageId });

  // 1. infrastructure
  let infra;
  try { infra = await ensureInfrastructure({ project, settings, engine: deps.engine, principal: `pipeline:execution-${executionId}`, executionId, audit, result, autoDeploy, kube: deps.kube }); }
  catch (e) { return sharedDown(e) ? done(STATUS.SKIPPED, SHARED_DOWN) : done(STATUS.FAILED, `infrastructure step failed: ${safeMsg(e)}`); }
  if (infra.stop) { step('infrastructure', infra.stop[0]); return done(infra.stop[0], infra.stop[1]); }
  const data = infra.data;
  step('infrastructure', 'APPLIED', result.approvedBy ? `approved by ${result.approvedBy}` : 'already applied');

  // 2. target reachable
  if (!(await deps.kube.reachable().catch(() => false))) return done(STATUS.SKIPPED, `target unavailable: cluster not reachable (${SHARED_DOWN})`);
  step('cluster', 'REACHABLE', cfg.context);

  // 3. one scanned image per component. A single-image project has the one staging image. A multi-component project
  // (three-tier) has one image per component: the Deploy stage built each from its own folder, scanned each with Trivy
  // and recorded image.components = { frontend: 'sha256:...', backend: 'sha256:...' }. A component without one stops here.
  const comps = data.classification?.components || [];
  const scanned = image.components || {};
  const imageIdOf = c => (comps.length === 1 ? image.localImageId : scanned[c.name]);
  if (comps.length !== 1 && (!comps.length || comps.some(c => !/^sha256:[a-f0-9]{64}$/.test(imageIdOf(c) || '')))) {
    return done(STATUS.NEEDS_REVIEW, `${comps.length}-component projects need one scanned image per component; the Deploy stage did not record one for each`);
  }
  const multi = comps.length > 1;
  const tag = image.sourceCommit;
  const hp = t => t.comp.healthPath || cfg.healthPath; // per-component probe path (multi-component projects only)
  const targets = [];
  for (const comp of [...comps].sort((a, b) => (b.name === 'backend') - (a.name === 'backend'))) { // backend first: the frontend resolves it at start
    const repoUrl = data.outputs?.components?.[comp.name]?.repository_url || '';
    if (!repoUrl.startsWith(`${cfg.registry}/cloudsentinel/p-${project.id}-`)) return done(STATUS.FAILED, 'project repository is not in the configured registry');
    targets.push({ comp, repoUrl, ref: `${repoUrl}:${tag}`, localImageId: imageIdOf(comp), state: null });
  }
  if (multi) Object.assign(result, { tag, components: targets.map(t => ({ name: t.comp.name, image: t.ref })) });
  else Object.assign(result, { tag, image: targets[0].ref, component: targets[0].comp.name });
  let arts;
  try { arts = await deps.engine.artifacts(project, { tag }); }
  catch (e) { return done(STATUS.FAILED, `manifest generation failed: ${safeMsg(e)}`); }
  for (const t of targets) {
    const art = multi ? arts.find(x => x.component === t.comp.name) : arts[0];
    if (!art) return done(STATUS.FAILED, `manifest generation failed: no manifests for ${t.comp.name}`);
    Object.assign(t, { art, ns: art.manifests.namespace, name: art.manifests.name });
  }
  const ns = targets[0].ns;
  if (multi) Object.assign(result, { namespace: ns, deployments: targets.map(t => t.name) });
  else Object.assign(result, { namespace: ns, deployment: targets[0].name });
  const label = t => (multi ? ` (${t.comp.name})` : '');

  // 4. registry: never overwrite a tag
  let pushed = false;
  for (const t of targets) {
    try {
      const existing = await deps.registry.describe(t.repoUrl, tag);
      if (holdsImage(existing, t.localImageId)) { step('push', 'SKIPPED', `tag already holds this exact image${label(t)}`); t.state = 'present'; }
      else if (existing.exists) {
        const running = await deps.kube.deployedImage(t.ns, t.name).catch(() => null);
        if (running === t.ref) {
          const health = await deps.kube.health(t.ns, t.name, t.comp.port, hp(t));
          step('health', health.ok ? 'OK' : 'FAILED', `${health.detail}${label(t)}`);
          await audit({ action: 'promote-push-skipped', tag, result: 'ALREADY_DEPLOYED' });
          if (!health.ok) return done(STATUS.FAILED, 'this commit is deployed but its health check failed');
          t.state = 'already';
        } else {
          await audit({ action: 'promote-push', tag, result: 'REFUSED_TAG_EXISTS' });
          return done(STATUS.FAILED, `tag ${tag} already exists in the registry with a different image; refusing to overwrite`);
        }
      } else {
        await deps.registry.push(t.localImageId, t.ref);
        pushed = true; t.state = 'pushed';
        step('push', 'PUSHED', `${t.ref}`);
        await audit({ action: 'promote-push', tag, result: 'PUSHED', profile: cfg.profile });
      }
    } catch (e) {
      await audit({ action: 'promote-push', tag, result: 'FAILED', error: safeMsg(e) });
      if (e.code === 'CREDENTIALS_EXPIRED') return done(STATUS.NEEDS_REVIEW, safeMsg(e));
      if (e.code === 'TAG_EXISTS') return done(STATUS.FAILED, `tag ${tag} already exists in the registry; refusing to overwrite`);
      return done(STATUS.FAILED, `registry push failed: ${safeMsg(e)}`);
    }
  }
  if (targets.every(t => t.state === 'already')) return done(STATUS.ALREADY_PROMOTED, 'this commit is already promoted and healthy; nothing changed');

  // 5. dry run (Kyverno admission) + apply + rollout + health; roll back on any failure after apply
  for (const t of targets) {
    try { await deps.kube.apply(t.art.manifests.yaml, { dryRun: true }); step('dry-run', 'ADMITTED', multi ? t.comp.name : undefined); }
    catch (e) { await audit({ action: 'promote-apply', tag, result: 'DENIED_BY_ADMISSION' }); return done(STATUS.FAILED, `admission dry run refused the manifests${label(t)}: ${safeMsg(e)}`); }
  }
  for (const t of targets) t.previous = await deps.kube.deployedImage(t.ns, t.name).catch(() => null);
  const undoApplied = async applied => {
    // Roll back every component that was applied and had a previous revision; one without cannot be rolled back.
    const parts = [];
    for (const t of applied) {
      const undo = t.previous ? await deps.kube.undo(t.ns, t.name, cfg.rolloutTimeoutSeconds).catch(e => ({ ok: false, detail: safeMsg(e) })) : { ok: false, detail: 'no previous revision to roll back to' };
      step('rollback', undo.ok ? 'OK' : 'FAILED', multi ? `${t.comp.name}: ${undo.detail}` : undo.detail);
      await audit({ action: 'promote-rollback', tag, result: undo.ok ? 'ROLLED_BACK' : 'ROLLBACK_FAILED', restoredImage: undo.ok ? t.previous : null });
      parts.push(undo);
    }
    return { ok: parts.every(u => u.ok), detail: parts.map(u => u.detail).join('; ') };
  };
  const appliedTargets = [];
  for (const t of targets) {
    try { await deps.kube.apply(t.art.manifests.yaml, { dryRun: false }); appliedTargets.push(t); step('apply', 'APPLIED', multi ? t.comp.name : undefined); await audit({ action: 'promote-apply', tag, result: 'APPLIED', previousImage: t.previous }); }
    catch (e) {
      await audit({ action: 'promote-apply', tag, result: 'FAILED' });
      if (appliedTargets.length) await undoApplied(appliedTargets);
      return done(STATUS.FAILED, `kubectl apply failed${label(t)}: ${safeMsg(e)}`);
    }
  }
  let failed = null; // { stage: 'rollout' | 'health check', component }
  for (const t of targets) {
    const rollout = await deps.kube.rollout(t.ns, t.name, cfg.rolloutTimeoutSeconds).catch(e => ({ ok: false, detail: safeMsg(e) }));
    step('rollout', rollout.ok ? 'OK' : 'FAILED', multi ? `${t.comp.name}: ${rollout.detail}` : rollout.detail);
    if (!rollout.ok) { failed = { stage: 'rollout', t }; break; }
  }
  if (!failed) {
    for (const t of targets) {
      const health = await deps.kube.health(t.ns, t.name, t.comp.port, hp(t)).catch(e => ({ ok: false, detail: safeMsg(e) }));
      step('health', health.ok ? 'OK' : 'FAILED', multi ? `${t.comp.name}: ${health.detail}` : health.detail);
      t.health = health;
      if (!health.ok) { failed = { stage: 'health check', t }; break; }
    }
  }
  if (failed) {
    const undo = await undoApplied(appliedTargets);
    return done(STATUS.FAILED, `${failed.stage} failed${label(failed.t)}; rollback ${undo.ok ? 'done' : 'not possible: ' + undo.detail}`, { rolledBack: undo.ok });
  }
  for (const t of targets) await audit({ action: 'promote-rollout', tag, result: 'HEALTHY', health: `${t.health.detail}${label(t)}` });
  return done(STATUS.PROMOTED, `${targets.map(t => t.ref.split('/').pop()).join(' and ')} rolled out to ${cfg.context} and is healthy`, { pushed });
}

// ---- real adapters ---------------------------------------------------------------------------------------------
function exec(file, args, { env, input, timeout = 120000, cwd } = {}) {
  return new Promise(resolve => {
    const child = spawn(file, args, { env, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', done = false;
    const timer = setTimeout(() => { child.kill('SIGKILL'); }, timeout);
    child.stdout.on('data', d => { if (stdout.length < 4e6) stdout += d; });
    child.stderr.on('data', d => { if (stderr.length < 1e6) stderr += d; });
    child.on('error', e => { if (!done) { done = true; clearTimeout(timer); resolve({ code: 127, stdout, stderr: String(e.message) }); } });
    child.on('close', code => { if (!done) { done = true; clearTimeout(timer); resolve({ code, stdout, stderr }); } });
    if (input !== undefined) child.stdin.end(input); else child.stdin.end();
  });
}
const tail = s => String(s || '').trim().split('\n').slice(-3).join(' | ').replace(/[A-Za-z0-9+/=]{40,}/g, '[REDACTED]').slice(0, 300);

function toolEnv(extra = {}) {
  return { PATH: `${path.join(os.homedir(), '.local/bin')}:/usr/local/bin:/usr/bin:/bin:/snap/bin`, HOME: os.homedir(), LANG: 'C.UTF-8', AWS_PAGER: '', ...extra };
}

// transform/mapNs exist for the Minikube stand-in test only (throw-away namespace); production uses the identity.
function kubeAdapter(cfg, { run = exec, kubectl = process.env.PROMOTE_KUBECTL_BIN || 'kubectl', transform = y => y, mapNs = n => n } = {}) {
  // EKS: the context lives in its own kubeconfig file (services/kubeTargets.js); the current context is never used.
  const kenv = () => toolEnv({ KUBECONFIG: require('./kubeTargets').kubeconfigFor(cfg.context) });
  const k = (args, opts = {}) => run(kubectl, ['--context', cfg.context, ...args], { env: kenv(), ...opts });
  return {
    async reachable() { const r = await k(['get', '--raw=/readyz', '--request-timeout=10s'], { timeout: 20000 }); return r.code === 0 && /ok/.test(r.stdout); },
    async deployedImage(ns, name) {
      const r = await k(['-n', mapNs(ns), 'get', 'deployment', name, '-o', 'jsonpath={.spec.template.spec.containers[0].image}', '--request-timeout=20s']);
      return r.code === 0 && r.stdout.trim() ? r.stdout.trim() : null;
    },
    async apply(yaml, { dryRun }) {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-promote-'));
      try {
        await fs.chmod(dir, 0o700);
        const file = path.join(dir, 'manifests.yaml');
        const text = transform(yaml);
        await fs.writeFile(file, text, { mode: 0o600 });
        if (dryRun) {
          // A server-side dry run cannot create the namespace, so on a first promotion every namespaced object would
          // fail with "namespace not found". Apply ONLY the generated Namespace document (PSA restricted + labels)
          // for real first; everything else is then admitted (Kyverno) as a dry run.
          const nsDoc = text.split(/^---$/m).find(d => /^kind: Namespace$/m.test(d));
          if (nsDoc) {
            const nsFile = path.join(dir, 'namespace.yaml');
            await fs.writeFile(nsFile, nsDoc.trim() + '\n', { mode: 0o600 });
            const n = await k(['apply', '-f', nsFile, '--request-timeout=60s'], { timeout: 120000 });
            if (n.code !== 0) throw promoteError(tail(n.stderr || n.stdout), 'KUBECTL_APPLY');
          }
        }
        const r = await k(['apply', ...(dryRun ? ['--dry-run=server'] : []), '-f', file, '--request-timeout=60s'], { timeout: 120000 });
        if (r.code !== 0) throw promoteError(tail(r.stderr || r.stdout), 'KUBECTL_APPLY');
        return tail(r.stdout);
      } finally { await fs.rm(dir, { recursive: true, force: true }); }
    },
    async rollout(ns, name, seconds) {
      const r = await k(['-n', mapNs(ns), 'rollout', 'status', `deployment/${name}`, `--timeout=${seconds}s`], { timeout: (seconds + 30) * 1000 });
      return { ok: r.code === 0, detail: tail(r.code === 0 ? r.stdout : r.stderr || r.stdout) };
    },
    async undo(ns, name, seconds) {
      const u = await k(['-n', mapNs(ns), 'rollout', 'undo', `deployment/${name}`]);
      if (u.code !== 0) return { ok: false, detail: tail(u.stderr) };
      const r = await this.rollout(ns, name, seconds);
      return { ok: r.ok, detail: `undo: ${tail(u.stdout)}; ${r.detail}` };
    },
    async health(ns, name, port, healthPath = '/') {
      const local = await freePort();
      const child = spawn(kubectl, ['--context', cfg.context, '-n', mapNs(ns), 'port-forward', `deployment/${name}`, `${local}:${port}`, '--address', '127.0.0.1'], { env: kenv(), stdio: ['ignore', 'pipe', 'pipe'] });
      try {
        await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(promoteError('port-forward did not start', 'PORT_FORWARD')), 20000);
          child.stdout.on('data', d => { if (/Forwarding from/.test(String(d))) { clearTimeout(t); resolve(); } });
          child.on('close', () => { clearTimeout(t); reject(promoteError('port-forward exited', 'PORT_FORWARD')); });
        });
        let last = 'no response';
        for (let i = 0; i < 5; i++) {
          const code = await httpStatus(`http://127.0.0.1:${local}${healthPath}`).catch(e => { last = e.message; return 0; });
          if (code >= 200 && code < 400) return { ok: true, detail: `GET ${healthPath} -> ${code} via port-forward` };
          if (code) last = `HTTP ${code}`;
          await new Promise(r => setTimeout(r, 2000));
        }
        return { ok: false, detail: `GET ${healthPath} via port-forward: ${last}` };
      } catch (e) { return { ok: false, detail: safeMsg(e) }; }
      finally { child.kill('SIGTERM'); }
    },
  };
}
function freePort() { return new Promise((resolve, reject) => { const s = net.createServer(); s.unref(); s.on('error', reject); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); }); }
function httpStatus(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { timeout: 5000 }, res => { res.resume(); resolve(res.statusCode); });
    req.on('timeout', () => req.destroy(new Error('timeout'))); req.on('error', reject);
  });
}

// A registry tag holds the staging image when the local image ID equals either the tag's own digest (containerd image
// store: the ID is the index/manifest digest) or the manifest's config digest (classic store: the ID is the config).
const holdsImage = (d, localImageId) => !!(d && d.exists && localImageId && (d.imageDigest === localImageId || d.configDigest === localImageId));

// ECR with the scoped profile. Tag immutability is checked here AND enforced by the repository (IMMUTABLE).
function ecrAdapter(cfg, { run = exec, aws = process.env.INFRA_AWS_BIN || path.join(os.homedir(), '.local/bin/aws'), docker = process.env.PROMOTE_DOCKER_BIN || 'docker' } = {}) {
  const awsEnv = toolEnv({ AWS_PROFILE: cfg.profile, AWS_REGION: cfg.region, AWS_DEFAULT_REGION: cfg.region, AWS_EC2_METADATA_DISABLED: 'true' });
  const repoName = repoUrl => { const m = new RegExp(`^${cfg.registry.replace(/\./g, '\\.')}/(cloudsentinel/p-[1-9][0-9]*-(app|frontend|backend))$`).exec(repoUrl); if (!m) throw promoteError('repository outside the configured registry', 'REGISTRY'); return m[1]; };
  const awsFail = r => /expired|login|sso|token/i.test(r.stderr) ? promoteError(`AWS login for profile ${cfg.profile} has expired; run: aws login --profile ${cfg.profile}`, 'CREDENTIALS_EXPIRED') : promoteError(`aws: ${tail(r.stderr)}`, 'AWS');
  async function describe(repoUrl, tag) {
    const r = await run(aws, ['ecr', 'batch-get-image', '--repository-name', repoName(repoUrl), '--image-ids', `imageTag=${tag}`, '--output', 'json'], { env: awsEnv, timeout: 30000 });
    if (r.code !== 0) throw awsFail(r);
    const out = JSON.parse(r.stdout || '{}');
    const img = (out.images || [])[0];
    if (!img) { if ((out.failures || []).every(f => f.failureCode === 'ImageTagDoesNotMatchDigest' || f.failureCode === 'ImageNotFound')) return { exists: false }; throw promoteError('registry lookup failed', 'AWS'); }
    let digest = null; try { digest = JSON.parse(img.imageManifest).config?.digest || null; } catch { /* unknown manifest */ }
    // imageDigest is the tag's own digest: with Docker's containerd image store the local image ID is that digest
    // (an OCI index), not the config digest, which an index does not have.
    const imageDigest = /^sha256:[a-f0-9]{64}$/.test(img.imageId?.imageDigest || '') ? img.imageId.imageDigest : null;
    return { exists: true, configDigest: digest, imageDigest };
  }
  async function push(localImageId, ref) {
    const dockerConfig = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-promote-docker-'));
    const dEnv = toolEnv({ DOCKER_CONFIG: dockerConfig, ...(process.env.DOCKER_HOST ? { DOCKER_HOST: process.env.DOCKER_HOST } : {}) });
    try {
      await fs.chmod(dockerConfig, 0o700);
      const pw = await run(aws, ['ecr', 'get-login-password'], { env: awsEnv, timeout: 30000 });
      if (pw.code !== 0 || !pw.stdout.trim()) throw awsFail(pw);
      const login = await run(docker, ['login', '--username', 'AWS', '--password-stdin', cfg.registry], { env: dEnv, input: pw.stdout.trim(), timeout: 60000 });
      pw.stdout = '';
      if (login.code !== 0) throw promoteError('registry login failed', 'REGISTRY');
      const t = await run(docker, ['tag', localImageId, ref], { env: dEnv });
      if (t.code !== 0) throw promoteError(`docker tag failed: ${tail(t.stderr)}`, 'DOCKER');
      const p = await run(docker, ['push', ref], { env: dEnv, timeout: 15 * 60 * 1000 });
      if (p.code !== 0) throw promoteError(/already exists|immutable/i.test(p.stderr) ? 'tag already exists (immutable)' : `docker push failed: ${tail(p.stderr)}`, /already exists|immutable/i.test(p.stderr) ? 'TAG_EXISTS' : 'DOCKER');
      const check = await describe(ref.slice(0, ref.lastIndexOf(':')), ref.slice(ref.lastIndexOf(':') + 1));
      if (!holdsImage(check, localImageId)) throw promoteError('pushed tag does not hold the staging image', 'DOCKER');
    } finally {
      await run(docker, ['logout', cfg.registry], { env: dEnv, timeout: 20000 }).catch(() => {});
      await fs.rm(dockerConfig, { recursive: true, force: true });
    }
  }
  return { describe, push };
}

// ---- pipeline entry ------------------------------------------------------------------------------------------------
async function loadSettings(pool, projectId) {
  // Fail closed to "none" (no promotion, existing behaviour): migration 024 not applied (42703), DB error, odd rows.
  try { return settingsFrom((await pool.query('SELECT promote_target, promote_approval FROM projects WHERE id=$1', [projectId]))?.rows?.[0]); }
  catch (e) { if (!e || e.code !== '42703') console.error('[promote] settings unavailable; promotion not attempted'); return settingsFrom(null); }
}

// Has the owner confirmed this project's architecture once (migration 028)? Any error means "no" (fail closed: the
// stage then asks for a confirmation instead of announcing an automatic deployment).
async function hasConfirmation(pool, projectId) {
  try { return ((await pool.query('SELECT 1 FROM auto_deploy_confirmations WHERE project_id=$1', [projectId]))?.rows || []).length > 0; }
  catch { return false; }
}

async function runForPipeline({ pool, projectId, executionId, userId, stagesCompleted, deployResult, deps: given = {} }) {
  const settings = await loadSettings(pool, projectId);
  if (settings.target !== 'eks') return null;
  let result;
  try {
    const { ownedProject, repositoryFiles } = require('./infrastructurePlanning');
    const project = await ownedProject(pool, userId, projectId);
    const { WorkloadInfrastructure } = require('./eksWorkloadEngine');
    const engine = given.engine || new WorkloadInfrastructure({ source: p => repositoryFiles(p, { withCode: true }) });
    const config = given.config || targetConfig();
    const autoDeploy = given.autoDeploy ?? (require('./autoDeploy/config').config().enabled ? { confirmed: await hasConfirmation(pool, projectId) } : false);
    result = await promote({ project, executionId, settings, stagesCompleted, autoDeploy, image: { localImageId: deployResult?.localImageId, sourceCommit: String(deployResult?.sourceCommit || '').trim(), ...(deployResult?.imageIds ? { components: deployResult.imageIds } : {}) } }, {
      engine, config, kube: given.kube || kubeAdapter(config), registry: given.registry || ecrAdapter(config),
      audit: given.audit || (entry => engine.recordAudit(project.id, entry)),
    });
  } catch (e) {
    result = { stage: 'Promote', status: STATUS.FAILED, reason: `promote stage error: ${safeMsg(e)}`, finishedAt: new Date().toISOString() };
  }
  try { await pool.query('UPDATE pipeline_executions SET promote_result=$1 WHERE id=$2 AND project_id=$3', [JSON.stringify(result), executionId, projectId]); }
  catch { console.error('[promote] could not record the stage result (is migration 024 applied?)'); }
  return result;
}

module.exports = { holdsImage, promote, runForPipeline, settingsFrom, targetConfig, requiredStages, kubeAdapter, ecrAdapter, exec, STATUS, SUCCESS, loadSettings };
