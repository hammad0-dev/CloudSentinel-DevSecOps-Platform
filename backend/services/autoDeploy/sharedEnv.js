'use strict';
// Shared EKS environment (terraform/environments/aws-demo + platform + monitoring) for automatic deployments
// (docs/auto-deploy.md, "Shared environment"). Option A: when a confirmed project passes every gate and the shared
// environment is not running, CloudSentinel creates it, then deploys the project.
//
//   plan (init, validate, Trivy IaC policy check, plan -out, show -json) -> plan policy (create only, allowed resource
//   types, name prefix, count) -> cost cap -> apply of exactly that plan file (inside the kill-switch lease) ->
//   platform (kubeconfig context, platform-install.sh, monitoring-install.sh) -> wait until the API answers -> READY
//
// - Serialized: one ensure()/destroy at a time (in-process lock). The state is a JSON file next to the engine
//   state, so a backend restart sees an unfinished creation.
// - Resumable: a failure records the phase. The next ensure() continues there. A failed or interrupted apply plans
//   again (Terraform plans only what is still missing; the plan must still be create-only).
// - Reuse: a running environment is reused. One that CloudSentinel did not create (EXTERNAL) is never destroyed here.
// - TTL: an environment created here is destroyed by sweep() once no project deployment is open for
//   AUTO_DEPLOY_SHARED_IDLE_MINUTES, and at the latest at its expiry (the latest deployment expiry + the idle time).
//   Destroy plans must be delete-only. Project namespaces (and their load balancers) are removed before, by the
//   project destroys.
// No AWS call is made by this file itself: the runner (sharedRunner) runs terraform, the AWS CLI and the scripts.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const fail = (message, status = 409, code = undefined) => Object.assign(new Error(message), { safe: true, status, ...(code ? { code } : {}) });
const PHASES = ['plan', 'apply', 'platform', 'wait'];
const ALLOWED_TYPES = /^(aws_(vpc|subnet|internet_gateway|nat_gateway|eip|route|route_table|route_table_association|security_group|security_group_rule|vpc_security_group_(ingress|egress)_rule|eks_cluster|eks_node_group|eks_addon|eks_access_entry|eks_access_policy_association|iam_role|iam_role_policy|iam_role_policy_attachment|iam_policy|iam_openid_connect_provider|kms_key|kms_alias|cloudwatch_log_group|cloudwatch_metric_alarm|sns_topic|sns_topic_subscription|sns_topic_policy|launch_template|flow_log|ecr_repository|ecr_lifecycle_policy|default_security_group|network_acl|default_network_acl|default_route_table)|tls_certificate|time_sleep|null_resource|random_[a-z_]+)$/;
const MAX_RESOURCES = 150;

// Plan policy: only the actions of `kind`, only allowed resource types, only cloudsentinel names. Returns reasons.
function inspectSharedPlan(summary, kind = 'create') {
  const problems = [];
  if (!Array.isArray(summary)) return ['the plan summary is missing'];
  if (summary.length > MAX_RESOURCES) problems.push(`the plan has ${summary.length} changes (more than ${MAX_RESOURCES})`);
  const want = kind === 'create' ? 'create' : 'delete';
  for (const r of summary) {
    const actions = (r.actions || []).filter(a => !['no-op', 'read'].includes(a));
    if (!actions.length) continue;
    if (actions.some(a => a !== want)) problems.push(`${r.address}: ${actions.join('+')} is not allowed (${want} only)`);
    if (!ALLOWED_TYPES.test(String(r.type || ''))) problems.push(`${r.address}: resource type ${r.type} is not allowed`);
    if (r.name && !/cloudsentinel/i.test(String(r.name))) problems.push(`${r.address}: name ${r.name} does not start with cloudsentinel`);
  }
  return problems.slice(0, 20);
}

class SharedEnvironment {
  // deps: { file, runner, kube, lease, cfg: { sharedHourlyCost, sharedIdleMinutes, maxHourlyCost }, now, sleep, log }
  constructor(deps) {
    Object.assign(this, { now: () => Date.now(), sleep: ms => new Promise(r => setTimeout(r, ms)), log: console, waitTries: 40 }, deps);
    this.lock = Promise.resolve();
    this.job = null;
  }

  read() {
    try { return JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { return { status: 'ABSENT' }; }
  }
  write(patch) {
    const next = { ...this.read(), ...patch, updatedAt: new Date(this.now()).toISOString() };
    next.history = [...(next.history || []).slice(-29), { status: next.status, phase: next.phase || null, at: next.updatedAt }];
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 1), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    return next;
  }
  serialized(fn) {
    const run = () => fn();
    const p = this.lock.then(run, run);
    this.lock = p.catch(() => {});
    return p;
  }

  // For the status API and the emails: creating | running | not running | destroying | failed.
  async status() {
    const s = this.read();
    const label = { CREATING: 'creating', READY: 'running', EXTERNAL: 'running', DESTROYING: 'destroying', FAILED: 'failed' }[s.status] || 'not running';
    return { status: label, state: s.status, phase: s.phase || null, createdByAutoDeploy: s.createdBy === 'auto', expiresAt: s.expiresAt || null, error: s.error || null, hourlyCost: this.cfg.sharedHourlyCost };
  }

  // Makes sure the shared environment is running; creates or resumes it otherwise. until: the expiry of the
  // deployment that needs it (the environment lives at least until then + the idle time).
  ensure({ until, onCreating = () => {} } = {}) {
    return this.serialized(async () => {
      const keepUntil = new Date(Date.parse(until || 0) + this.cfg.sharedIdleMinutes * 60e3).toISOString();
      let s = this.read();
      const reachable = await this.kube.reachable().catch(() => false);
      const unfinished = s.createdBy === 'auto' && (s.status === 'CREATING' || (s.status === 'FAILED' && s.phase !== 'destroy'));
      if (reachable && !unfinished) {
        const ours = s.createdBy === 'auto';
        this.write({ status: ours ? 'READY' : 'EXTERNAL', phase: null, error: null, lastUsedAt: new Date(this.now()).toISOString(),
          expiresAt: ours ? [s.expiresAt, keepUntil].filter(Boolean).sort().pop() : null });
        return { reused: true };
      }
      if (this.cfg.maxHourlyCost === null || this.cfg.sharedHourlyCost > this.cfg.maxHourlyCost) {
        throw fail(`the shared EKS environment costs about USD ${this.cfg.sharedHourlyCost.toFixed(3)} per hour, over the cap (INFRA_MAX_HOURLY_COST); it was not created`, 409, 'COST_CAP');
      }
      // Resume: a failed apply (or an interrupted one) plans again; later phases continue where they stopped.
      let phase = unfinished ? (s.phase === 'apply' ? 'plan' : s.phase || 'plan') : 'plan';
      if (!PHASES.includes(phase)) phase = 'plan';
      await onCreating();
      s = this.write({ status: 'CREATING', phase, createdBy: 'auto', createdAt: unfinished && s.createdAt ? s.createdAt : new Date(this.now()).toISOString(), expiresAt: [unfinished ? s.expiresAt : null, keepUntil].filter(Boolean).sort().pop(), error: null });
      let plan = null;
      try {
        for (const step of PHASES.slice(PHASES.indexOf(phase))) {
          this.write({ status: 'CREATING', phase: step });
          if (step === 'plan') {
            plan = await this.runner.plan();
            const problems = inspectSharedPlan(plan.summary, 'create');
            if (problems.length) throw fail(`the shared environment plan was refused by policy: ${problems.join('; ')}`);
            this.write({ planHash: plan.hash, planResources: plan.summary.length });
          } else if (step === 'apply') {
            await this.lease.with('shared-apply', () => this.runner.apply(plan.hash));
          } else if (step === 'platform') {
            await this.runner.platform();
          } else if (step === 'wait') {
            let ok = false;
            for (let i = 0; i < this.waitTries && !ok; i++) { ok = await this.kube.reachable().catch(() => false); if (!ok) await this.sleep(15000); }
            if (!ok) throw fail('the shared EKS environment was created but its API did not answer');
          }
        }
      } catch (e) {
        const current = this.read();
        this.write({ status: 'FAILED', phase: current.phase, error: (e.safe ? e.message : 'unexpected error').slice(0, 400) });
        throw fail(`the shared EKS environment could not be created (${current.phase}): ${e.safe ? e.message : 'unexpected error'}. The next attempt continues from there`, 502, 'SHARED_ENV_FAILED');
      }
      this.write({ status: 'READY', phase: null, error: null, readyAt: new Date(this.now()).toISOString(), lastUsedAt: new Date(this.now()).toISOString() });
      return { reused: false, created: true };
    });
  }

  // A restart during a creation: nothing runs any more; mark it FAILED at its phase so the next ensure() resumes.
  recover() {
    const s = this.read();
    if (s.status === 'CREATING') this.write({ status: 'FAILED', error: 'interrupted by a backend restart; the next deployment continues from here' });
    if (s.status === 'DESTROYING') this.write({ status: 'FAILED', phase: 'destroy', error: 'destroy interrupted by a backend restart; it is retried' });
  }

  // Timer: destroy an environment created here when nothing uses it any more. open: number of open deployments.
  sweep({ open }) {
    return this.serialized(async () => {
      const s = this.read();
      if (s.createdBy !== 'auto' || !(['READY'].includes(s.status) || (s.status === 'FAILED' && s.phase === 'destroy'))) return null;
      const now = this.now();
      if (open > 0) { this.write({ lastUsedAt: new Date(now).toISOString() }); return null; }
      const idleSince = Date.parse(s.lastUsedAt || s.readyAt || 0) || 0;
      const due = now - idleSince >= this.cfg.sharedIdleMinutes * 60e3 || (s.expiresAt && now >= Date.parse(s.expiresAt));
      if (!due && s.status !== 'FAILED') return null;
      this.write({ status: 'DESTROYING', phase: 'destroy' });
      try {
        const plan = await this.runner.destroyPlan();
        const problems = inspectSharedPlan(plan.summary, 'delete');
        if (problems.length) throw fail(`the shared environment destroy plan was refused by policy: ${problems.join('; ')}`);
        await this.lease.with('shared-destroy', () => this.runner.destroy(plan.hash));
      } catch (e) {
        this.write({ status: 'FAILED', phase: 'destroy', error: (e.safe ? e.message : 'unexpected error').slice(0, 400) });
        return { destroyed: false, error: e.safe ? e.message : 'unexpected error' };
      }
      this.write({ status: 'ABSENT', phase: null, error: null, createdBy: null, expiresAt: null, destroyedAt: new Date(now).toISOString() });
      return { destroyed: true };
    });
  }
}

// ---- real runner (terraform / AWS CLI / scripts); not used by the tests --------------------------------------
// Runs in SHARED_ENV_TF_DIR with AWS_PROFILE=SHARED_ENV_AWS_PROFILE. The alert email is read from
// SHARED_ENV_ALERT_EMAIL_FILE into TF_VAR_alert_email and never logged. Output is kept only as exit codes and
// redacted tails.
function sharedRunner({ tfDir, varFiles = [], profile, kubeContext, alertEmailFile, repoRoot, run, tools, redact = s => s }) {
  const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
  const env = () => {
    const e = { PATH: `${process.env.HOME}/.local/bin:/usr/bin:/bin:/snap/bin`, HOME: process.env.HOME, AWS_PROFILE: profile, AWS_REGION: 'ap-south-1', AWS_DEFAULT_REGION: 'ap-south-1', AWS_PAGER: '', TF_IN_AUTOMATION: 'true', TF_INPUT: '0', CHECKPOINT_DISABLE: '1', ...(process.env.KUBECONFIG ? { KUBECONFIG: process.env.KUBECONFIG } : {}) };
    try { const a = fs.readFileSync(alertEmailFile, 'utf8').split('\n')[0].trim(); if (a) e.TF_VAR_alert_email = a; } catch { /* optional */ }
    return e;
  };
  const step = async (name, exe, args, { cwd = tfDir, timeout = 600000 } = {}) => {
    const r = await run(exe, args, { cwd, env: env(), timeout });
    if (r.code !== 0) throw fail(`${name} failed: ${redact(String(r.stderr || r.stdout || '')).slice(-300)}`);
    return r;
  };
  const vars = varFiles.flatMap(f => ['-var-file', f]);
  const summaryOf = async file => {
    const show = await step('terraform show', tools.terraform, ['show', '-json', file]);
    return (JSON.parse(show.stdout).resource_changes || []).map(c => ({ address: c.address, type: c.type, name: c.change?.after?.name || c.change?.before?.name || null, actions: c.change?.actions || [] }));
  };
  return {
    async plan() {
      await step('terraform init', tools.terraform, ['init', '-input=false', '-no-color']);
      await step('terraform validate', tools.terraform, ['validate', '-no-color']);
      await step('Trivy IaC policy check', tools.trivy, ['config', '--quiet', '--severity', 'HIGH,CRITICAL', '--exit-code', '1', '.']);
      await step('terraform plan', tools.terraform, ['plan', '-input=false', '-no-color', '-out', 'shared.tfplan', ...vars], { timeout: 900000 });
      const file = path.join(tfDir, 'shared.tfplan');
      return { hash: sha(file), summary: await summaryOf(file) };
    },
    async apply(hash) {
      const file = path.join(tfDir, 'shared.tfplan');
      if (sha(file) !== hash) throw fail('the shared plan file changed after the policy check; nothing applied');
      await step('terraform apply', tools.terraform, ['apply', '-input=false', '-no-color', 'shared.tfplan'], { timeout: 3600000 });
      fs.rmSync(file, { force: true });
    },
    async platform() {
      await step('kubeconfig', tools.aws, ['eks', 'update-kubeconfig', '--region', 'ap-south-1', '--name', process.env.EKS_CLUSTER_NAME || 'cloudsentinel-eks', '--alias', kubeContext]);
      await step('restore the default context', 'kubectl', ['config', 'use-context', 'minikube']);
      const role = (await step('terraform output', tools.terraform, ['output', '-raw', 'eso_role_arn'])).stdout.trim();
      await step('platform install', 'bash', [path.join(repoRoot, 'k8s/eks/platform-install.sh'), kubeContext, role], { cwd: repoRoot, timeout: 1800000 });
      await step('monitoring install', 'bash', [path.join(repoRoot, 'k8s/eks/monitoring-install.sh'), kubeContext], { cwd: repoRoot, timeout: 1800000 });
      await step('restore the default context', 'kubectl', ['config', 'use-context', 'minikube']);
    },
    async destroyPlan() {
      await step('terraform plan -destroy', tools.terraform, ['plan', '-destroy', '-input=false', '-no-color', '-out', 'shared-destroy.tfplan', ...vars], { timeout: 900000 });
      const file = path.join(tfDir, 'shared-destroy.tfplan');
      return { hash: sha(file), summary: await summaryOf(file) };
    },
    async destroy(hash) {
      const file = path.join(tfDir, 'shared-destroy.tfplan');
      if (sha(file) !== hash) throw fail('the shared destroy plan file changed after the policy check; nothing destroyed');
      await step('terraform apply (destroy)', tools.terraform, ['apply', '-input=false', '-no-color', 'shared-destroy.tfplan'], { timeout: 3600000 });
      fs.rmSync(file, { force: true });
    },
  };
}

module.exports = { SharedEnvironment, sharedRunner, inspectSharedPlan, PHASES };
