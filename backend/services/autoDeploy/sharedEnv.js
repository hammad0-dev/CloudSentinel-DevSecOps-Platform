'use strict';
// Shared EKS environment (terraform/environments/aws-demo + platform + monitoring) for automatic deployments
// (docs/auto-deploy.md, "Shared environment"). Option A: when a confirmed project passes every gate and the shared
// environment is not running, CloudSentinel creates it, then deploys the project.
//
//   preflight (var files incl. local.tfvars, AWS sign-in of the admin profile, cluster missing vs. unreachable) ->
//   plan (init, validate, plan -out, show -json) -> checks (Trivy IaC gate, plan policy: create only, exactly the
//   resource types of the shared stack, cloudsentinel names, count) -> apply of exactly that plan file (inside the
//   kill-switch lease) -> platform (EKS kubeconfig file with the context alias, platform-install.sh, monitoring-install.sh) -> wait until the
//   API answers -> READY
//
// - Preflight problems (local.tfvars missing, sign-in expired, cluster exists but its API does not answer from this
//   machine) change nothing: no phase is started, the recorded phase of an unfinished creation is kept, and the
//   problem is shown on the status API (`problem`) until the next attempt succeeds.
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
const { loginProblem } = require('./awsLogin');
const { eksKubeconfigFile } = require('../kubeTargets');

const fail = (message, status = 409, code = undefined) => Object.assign(new Error(message), { safe: true, status, ...(code ? { code } : {}) });
const PHASES = ['plan', 'checks', 'apply', 'platform', 'wait'];
// Exactly the managed resource types of terraform/environments/aws-demo: the 43 types of the 2026-11-23 evidence plan
// (docs/evidence/eks/stage3/shared-plan-summary.txt, 82 resources) plus aws_cloudwatch_query_definition (security.tf,
// 3 saved queries; 85 resources). Anything else is refused. GuardDuty (enable_guardduty, off) is deliberately absent.
const ALLOWED_TYPES = new Set([
  'aws_cloudtrail', 'aws_cloudwatch_log_group', 'aws_cloudwatch_log_metric_filter', 'aws_cloudwatch_metric_alarm', 'aws_cloudwatch_query_definition',
  'aws_default_network_acl', 'aws_default_route_table', 'aws_default_security_group', 'aws_eip',
  'aws_eks_access_entry', 'aws_eks_access_policy_association', 'aws_eks_addon', 'aws_eks_cluster', 'aws_eks_node_group',
  'aws_flow_log', 'aws_iam_openid_connect_provider', 'aws_iam_policy', 'aws_iam_role', 'aws_iam_role_policy', 'aws_iam_role_policy_attachment',
  'aws_internet_gateway', 'aws_kms_alias', 'aws_kms_key', 'aws_launch_template', 'aws_nat_gateway', 'aws_route', 'aws_route_table', 'aws_route_table_association',
  'aws_s3_bucket', 'aws_s3_bucket_lifecycle_configuration', 'aws_s3_bucket_ownership_controls', 'aws_s3_bucket_policy', 'aws_s3_bucket_public_access_block',
  'aws_s3_bucket_server_side_encryption_configuration', 'aws_s3_bucket_versioning',
  'aws_security_group', 'aws_security_group_rule', 'aws_sns_topic', 'aws_sns_topic_policy', 'aws_sns_topic_subscription',
  'aws_subnet', 'aws_vpc', 'null_resource', 'time_sleep',
]);
// Names the community modules generate from a fixed prefix (name_prefix) or that AWS fixes. They are unknown in a
// create plan (so not checked there) and known in a destroy plan. Each is accepted only at its exact address and only
// with its exact generated shape; every other known name must contain "cloudsentinel".
const MODULE_NAMES = [
  [/^module\.vpc\.aws_default_security_group\.this\[0\]$/, /^default$/],
  [/^module\.vpc\.aws_iam_role\.vpc_flow_log_cloudwatch\[0\]$/, /^vpc-flow-log-role-[0-9a-f]{26}$/],
  [/^module\.vpc\.aws_iam_policy\.vpc_flow_log_cloudwatch\[0\]$/, /^vpc-flow-log-to-cloudwatch-[0-9a-f]{26}$/],
  [/^module\.eks\.module\.eks_managed_node_group\["default"\]\.aws_iam_role\.this\[0\]$/, /^default-eks-node-group-[0-9a-f]{26}$/],
  [/^module\.eks\.module\.eks_managed_node_group\["default"\]\.aws_launch_template\.this\[0\]$/, /^default-[0-9a-f]{26}$/],
];
const MAX_RESOURCES = 150;
const nameAllowed = (address, name) => /cloudsentinel/i.test(name) || MODULE_NAMES.some(([a, n]) => a.test(address) && n.test(name));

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
    if (!ALLOWED_TYPES.has(String(r.type || ''))) problems.push(`${r.address}: resource type ${r.type} is not allowed`);
    if (r.name && !nameAllowed(String(r.address || ''), String(r.name))) problems.push(`${r.address}: name ${r.name} does not contain cloudsentinel`);
  }
  return problems.slice(0, 20);
}

class SharedEnvironment {
  // deps: { file, runner, kube, lease, login ({ check(profiles) }, optional), now, sleep, log,
  //         cfg: { sharedHourlyCost, sharedIdleMinutes, maxHourlyCost, profile (admin profile of the shared stack) } }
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
    return { status: label, state: s.status, phase: s.phase || null, createdByAutoDeploy: s.createdBy === 'auto', expiresAt: s.expiresAt || null, error: s.error || null, errorCode: s.errorCode || null,
      problem: s.problem || null, hourlyCost: this.cfg.sharedHourlyCost };
  }

  // Before anything is created or destroyed: the var files exist, the admin profile is signed in. Throws a safe
  // error with a code; records it as `problem` (status, phase and history are not touched).
  async preflight() {
    try {
      await this.runner.preflight?.();
      if (this.login) await this.login.check([this.cfg.profile || 'cloudsentinel-admin']);
    } catch (e) { throw this.problem(e); }
  }
  problem(e) {
    const err = e?.safe ? e : fail('unexpected error during the shared environment checks', 502, 'SHARED_ENV_FAILED');
    try { this.write({ problem: { code: err.code || null, message: String(err.message).slice(0, 400), at: new Date(this.now()).toISOString() } }); } catch { /* state not writable: the error is still thrown */ }
    return err;
  }

  // Not reachable from here: is the cluster missing (create it) or present but unreachable (the API allows only
  // api_public_cidrs; the operator's public IP changed)? Only for a fresh creation: a resumed one created it itself.
  async assertClusterMissing() {
    if (!this.runner.clusterStatus) return;
    let status;
    try { status = await this.runner.clusterStatus(); } catch (e) { throw this.problem(e); }
    if (!status) return;
    if (status === 'ACTIVE') {
      throw this.problem(fail('the shared EKS cluster exists but its API does not answer from this machine: your public IP has probably changed. Refresh api_public_cidrs: run scripts/init-local-tfvars.sh --force, then update the cluster by hand (docs/auto-deploy.md, "Cluster unreachable"). Nothing was created', 409, 'SHARED_ENV_UNREACHABLE'));
    }
    throw this.problem(fail(`the shared EKS cluster exists and is ${status}; nothing was created. Retry when it is ACTIVE or gone`, 409, 'SHARED_ENV_BUSY'));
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
      // Preflight first: nothing below runs (and no "creating" email goes out) while local.tfvars is missing, the
      // admin sign-in expired, or the cluster exists but is unreachable from here.
      await this.preflight();
      if (!unfinished) await this.assertClusterMissing();
      // Resume: a failed apply (or an interrupted one) plans again, and so do the checks (the plan is not kept);
      // the platform and wait phases continue where they stopped.
      let phase = unfinished ? (['checks', 'apply'].includes(s.phase) ? 'plan' : s.phase || 'plan') : 'plan';
      if (!PHASES.includes(phase)) phase = 'plan';
      await onCreating();
      s = this.write({ status: 'CREATING', phase, createdBy: 'auto', createdAt: unfinished && s.createdAt ? s.createdAt : new Date(this.now()).toISOString(), expiresAt: [unfinished ? s.expiresAt : null, keepUntil].filter(Boolean).sort().pop(), error: null, errorCode: null, problem: null });
      let plan = null;
      try {
        for (const step of PHASES.slice(PHASES.indexOf(phase))) {
          this.write({ status: 'CREATING', phase: step });
          if (step === 'plan') {
            plan = await this.runner.plan();
            this.write({ planHash: plan.hash, planResources: plan.summary.length });
          } else if (step === 'checks') {
            await this.runner.checks(); // Trivy IaC gate (HIGH/CRITICAL fail)
            const problems = inspectSharedPlan(plan.summary, 'create');
            if (problems.length) throw fail(`the shared environment plan was refused by policy: ${problems.join('; ')}`);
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
        const code = e.safe && e.code === 'AWS_LOGIN_EXPIRED' ? 'AWS_LOGIN_EXPIRED' : 'SHARED_ENV_FAILED';
        this.write({ status: 'FAILED', phase: current.phase, error: (e.safe ? e.message : 'unexpected error').slice(0, 400), errorCode: code });
        throw fail(`the shared EKS environment could not be created (${current.phase}): ${e.safe ? e.message : 'unexpected error'}. The next attempt continues from there`, 502, code);
      }
      this.write({ status: 'READY', phase: null, error: null, errorCode: null, problem: null, readyAt: new Date(this.now()).toISOString(), lastUsedAt: new Date(this.now()).toISOString() });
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
      // Sign-in and var files first: an expired sign-in is reported as such (and retried by the timer) instead of
      // a Terraform error half-way through the destroy.
      try { await this.preflight(); }
      catch (e) {
        this.write({ status: 'FAILED', phase: 'destroy', error: e.message.slice(0, 400), errorCode: e.code || null });
        return { destroyed: false, error: e.message, code: e.code || null };
      }
      this.write({ status: 'DESTROYING', phase: 'destroy', problem: null });
      try {
        const plan = await this.runner.destroyPlan();
        const problems = inspectSharedPlan(plan.summary, 'delete');
        if (problems.length) throw fail(`the shared environment destroy plan was refused by policy: ${problems.join('; ')}`);
        await this.lease.with('shared-destroy', () => this.runner.destroy(plan.hash));
      } catch (e) {
        this.write({ status: 'FAILED', phase: 'destroy', error: (e.safe ? e.message : 'unexpected error').slice(0, 400), errorCode: e.code || null });
        return { destroyed: false, error: e.safe ? e.message : 'unexpected error', code: e.code || null };
      }
      this.write({ status: 'ABSENT', phase: null, error: null, errorCode: null, problem: null, createdBy: null, expiresAt: null, destroyedAt: new Date(now).toISOString() });
      return { destroyed: true };
    });
  }
}

// ---- real runner (terraform / AWS CLI / scripts); not used by the tests --------------------------------------
// Runs in SHARED_ENV_TF_DIR with AWS_PROFILE=SHARED_ENV_AWS_PROFILE. The alert email is read from
// SHARED_ENV_ALERT_EMAIL_FILE into TF_VAR_alert_email and never logged. Output is kept only as exit codes and
// redacted tails.
// Trivy skips only the example directories that ship inside downloaded modules (third-party YAML that is never
// applied). The modules themselves stay scanned, so findings on our own module calls still fail the gate; the two
// reviewed exceptions are inline #trivy:ignore comments on module "eks" (main.tf, docs/eks-cost-gate.md).
const TRIVY_ARGS = ['config', '--quiet', '--severity', 'HIGH,CRITICAL', '--skip-dirs', '.terraform/modules/*/examples', '--exit-code', '1', '.'];

// kubeconfig: `aws eks update-kubeconfig` writes the EKS context (--alias kubeContext) into its OWN file
// (EKS_KUBECONFIG, services/kubeTargets.js), never into the user's kubeconfig, so the current context of the default
// kubeconfig is never changed. Every EKS kubectl / helm call names --context / --kube-context explicitly.
function sharedRunner({ tfDir, varFiles = [], profile, kubeContext, alertEmailFile, repoRoot, run, tools, redact = s => s, clusterName = process.env.EKS_CLUSTER_NAME || 'cloudsentinel-eks',
  eksKubeconfig = eksKubeconfigFile(), kubeconfigFor = context => require('../kubeTargets').kubeconfigFor(context) }) {
  const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
  const env = () => {
    const e = { PATH: `${process.env.HOME}/.local/bin:/usr/bin:/bin:/snap/bin`, HOME: process.env.HOME, AWS_PROFILE: profile, AWS_REGION: 'ap-south-1', AWS_DEFAULT_REGION: 'ap-south-1', AWS_PAGER: '', TF_IN_AUTOMATION: 'true', TF_INPUT: '0', CHECKPOINT_DISABLE: '1', KUBECONFIG: kubeconfigFor(kubeContext) };
    try { const a = fs.readFileSync(alertEmailFile, 'utf8').split('\n')[0].trim(); if (a) e.TF_VAR_alert_email = a; } catch { /* optional */ }
    return e;
  };
  const step = async (name, exe, args, { cwd = tfDir, timeout = 600000 } = {}) => {
    const r = await run(exe, args, { cwd, env: env(), timeout });
    if (r.code !== 0) {
      const text = String(r.stderr || r.stdout || '');
      const login = loginProblem(text, [profile]);
      if (login) throw fail(`${name} failed: ${login}`, 409, 'AWS_LOGIN_EXPIRED');
      throw fail(`${name} failed: ${redact(text).slice(-300)}`);
    }
    return r;
  };
  const vars = varFiles.flatMap(f => ['-var-file', f]);
  const summaryOf = async file => {
    const show = await step('terraform show', tools.terraform, ['show', '-json', file]);
    return (JSON.parse(show.stdout).resource_changes || []).map(c => ({ address: c.address, type: c.type, name: c.change?.after?.name || c.change?.before?.name || null, actions: c.change?.actions || [] }));
  };
  return {
    // Every -var-file must exist. local.tfvars (gitignored) holds api_public_cidrs; without it Terraform would stop
    // later with a missing-variable error.
    async preflight() {
      for (const f of varFiles) {
        if (fs.existsSync(path.join(tfDir, f))) continue;
        if (f === 'local.tfvars') throw fail('terraform/environments/aws-demo/local.tfvars is missing: run scripts/init-local-tfvars.sh (it writes api_public_cidrs from your current public IP), then retry; nothing was changed', 409, 'LOCAL_TFVARS_MISSING');
        throw fail(`the Terraform variable file ${f} is missing in the shared environment directory; nothing was changed`, 409, 'LOCAL_TFVARS_MISSING');
      }
    },
    // EKS cluster status (ACTIVE, CREATING, DELETING, ...) or null when it does not exist. Read only.
    async clusterStatus() {
      const r = await run(tools.aws, ['eks', 'describe-cluster', '--region', 'ap-south-1', '--name', clusterName, '--query', 'cluster.status', '--output', 'text'], { cwd: tfDir, env: env(), timeout: 60000 });
      const text = String(r.stderr || r.stdout || '');
      if (r.code === 0) { const st = String(r.stdout || '').trim(); return /^[A-Z_]{3,20}$/.test(st) ? st : 'UNKNOWN'; }
      if (/ResourceNotFoundException|No cluster found/i.test(text)) return null;
      const login = loginProblem(text, [profile]);
      if (login) throw fail(login, 409, 'AWS_LOGIN_EXPIRED');
      throw fail('could not check whether the shared EKS cluster exists (aws eks describe-cluster failed); nothing was changed', 502, 'SHARED_ENV_UNCHECKED');
    },
    async checks() {
      await step('Trivy IaC policy check', tools.trivy, TRIVY_ARGS);
    },
    async plan() {
      await step('terraform init', tools.terraform, ['init', '-input=false', '-no-color']);
      await step('terraform validate', tools.terraform, ['validate', '-no-color']);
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
      fs.mkdirSync(path.dirname(eksKubeconfig), { recursive: true, mode: 0o700 });
      await step('kubeconfig', tools.aws, ['eks', 'update-kubeconfig', '--region', 'ap-south-1', '--name', clusterName, '--alias', kubeContext, '--kubeconfig', eksKubeconfig]);
      const role = (await step('terraform output', tools.terraform, ['output', '-raw', 'eso_role_arn'])).stdout.trim();
      await step('platform install', 'bash', [path.join(repoRoot, 'k8s/eks/platform-install.sh'), kubeContext, role], { cwd: repoRoot, timeout: 1800000 });
      await step('monitoring install', 'bash', [path.join(repoRoot, 'k8s/eks/monitoring-install.sh'), kubeContext], { cwd: repoRoot, timeout: 1800000 });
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

module.exports = { SharedEnvironment, sharedRunner, inspectSharedPlan, PHASES, ALLOWED_TYPES, TRIVY_ARGS };
