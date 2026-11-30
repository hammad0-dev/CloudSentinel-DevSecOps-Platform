'use strict';
// Safety checks of the automatic shared-environment creation (docs/auto-deploy.md, "Shared environment"; Modules 8, 9,
// 11): plan policy against the real aws-demo resource set, Trivy gate arguments and reviewed exceptions, local.tfvars
// preflight, cluster missing vs. unreachable, AWS sign-in checks (fail fast, resume from the failed step) and the
// creation progress shown on the Cloud and CI/CD pages. Mocked runner, kube, engine and AWS CLI; no AWS, no Terraform.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { SharedEnvironment, sharedRunner, inspectSharedPlan, ALLOWED_TYPES, TRIVY_ARGS } = require('../services/autoDeploy/sharedEnv');
const { awsLogin, loginProblem } = require('../services/autoDeploy/awsLogin');
const { progressOf, architectureKey } = require('../services/autoDeploy/service');
const { ApplyLease, killFile } = require('../services/applyLease');
const { setup, settle, fakeEngine, fakeKube, sentTo, PASSED_STAGES, COMMIT, CLASSIFICATION } = require('./auto-deploy-fixture');

const REPO = path.join(__dirname, '../..');
const TF = path.join(REPO, 'terraform/environments/aws-demo');
const FIXTURE = require('./fixtures/shared-plan-aws-demo.json');
const OWNER = 'owner@example.org', ADMIN = 'admin@example.org';
const safe = (m, code) => Object.assign(new Error(m), { safe: true, code });

// ---- plan policy -------------------------------------------------------------------------------------------------
test('the evidence plan passes: exactly the 43 types of 2026-11-23 plus the 3 query definitions, nothing else allowed', () => {
  const evidence = fs.readFileSync(path.join(REPO, 'docs/evidence/eks/stage3/shared-plan-summary.txt'), 'utf8');
  const counts = Object.fromEntries([...evidence.matchAll(/^\s+(\d+) (aws_[a-z0-9_]+|null_resource|time_sleep)$/gm)].map(m => [m[2], Number(m[1])]));
  assert.equal(Object.keys(counts).length, 43);
  assert.equal(Object.values(counts).reduce((a, b) => a + b, 0), 82);
  assert.deepEqual([...ALLOWED_TYPES].sort(), [...Object.keys(counts), 'aws_cloudwatch_query_definition'].sort(), 'allowlist = evidence types + query definitions');
  // The fixture is the same resource set (types and counts) as the evidence plan + 3 query definitions.
  const fixtureCounts = {};
  for (const r of FIXTURE.create) fixtureCounts[r.type] = (fixtureCounts[r.type] || 0) + 1;
  assert.deepEqual(fixtureCounts, { ...counts, aws_cloudwatch_query_definition: 3 });
  assert.deepEqual(inspectSharedPlan(FIXTURE.create, 'create'), []);
  assert.deepEqual(inspectSharedPlan(FIXTURE.delete, 'delete'), [], 'the destroy plan of the same stack passes too (module-generated names)');
});

test('plan policy refuses an unknown type, a delete or replace, and a name without cloudsentinel', () => {
  const ok = FIXTURE.create;
  const withRow = row => [...ok, row];
  assert.match(inspectSharedPlan(withRow({ address: 'aws_instance.miner', type: 'aws_instance', name: 'cloudsentinel-x', actions: ['create'] })).join(), /aws_instance\.miner: resource type aws_instance is not allowed/);
  assert.match(inspectSharedPlan(withRow({ address: 'aws_guardduty_detector.this[0]', type: 'aws_guardduty_detector', actions: ['create'] })).join(), /aws_guardduty_detector is not allowed/);
  assert.match(inspectSharedPlan(withRow({ address: 'module.vpc.aws_vpc.this[0]', type: 'aws_vpc', actions: ['delete'] })).join(), /delete is not allowed \(create only\)/);
  assert.match(inspectSharedPlan(withRow({ address: 'aws_iam_role.eso', type: 'aws_iam_role', name: 'cloudsentinel-eso-irsa', actions: ['delete', 'create'] })).join(), /delete\+create is not allowed/);
  assert.match(inspectSharedPlan(withRow({ address: 'aws_iam_role_policy.trail_logs', type: 'aws_iam_role_policy', name: 'write-cloudtrail-log-group', actions: ['create'] })).join(), /name write-cloudtrail-log-group does not contain cloudsentinel/);
  // Module-generated names are accepted only at their own address and in their exact shape.
  assert.match(inspectSharedPlan([{ address: 'aws_iam_role.other', type: 'aws_iam_role', name: 'vpc-flow-log-role-012267155b757f6d3a084f09d6', actions: ['delete'] }], 'delete').join(), /does not contain cloudsentinel/);
  assert.match(inspectSharedPlan([{ address: 'module.vpc.aws_iam_role.vpc_flow_log_cloudwatch[0]', type: 'aws_iam_role', name: 'vpc-flow-log-role-admin', actions: ['delete'] }], 'delete').join(), /does not contain cloudsentinel/);
  // Destroy plans stay delete-only.
  assert.match(inspectSharedPlan([{ ...FIXTURE.delete[0], actions: ['create'] }], 'delete').join(), /create is not allowed \(delete only\)/);
});

test('every literal resource name in aws-demo contains cloudsentinel (the renamed CloudTrail inline policy included)', () => {
  for (const file of ['main.tf', 'security.tf']) {
    const src = fs.readFileSync(path.join(TF, file), 'utf8');
    for (const block of src.split(/\n(?=resource ")/).filter(b => b.startsWith('resource "'))) {
      const type = block.match(/^resource "([a-z0-9_]+)"/)[1];
      if (/aws_guardduty/.test(type)) continue; // count = 0 (enable_guardduty = false), not allowed by the policy
      assert.ok(ALLOWED_TYPES.has(type), `${file}: ${type} must be in the allowlist`);
      for (const m of block.matchAll(/^ {2}name\s*=\s*"([^"]+)"/gm)) assert.match(m[1], /cloudsentinel/, `${file}: ${type} name ${m[1]}`);
    }
  }
  assert.match(fs.readFileSync(path.join(TF, 'security.tf'), 'utf8'), /name {3}= "cloudsentinel-write-cloudtrail-log-group"/);
});

// ---- Trivy gate --------------------------------------------------------------------------------------------------
test('Trivy gate: HIGH/CRITICAL with exit code 1; only the example directories of downloaded modules are skipped', () => {
  assert.deepEqual(TRIVY_ARGS, ['config', '--quiet', '--severity', 'HIGH,CRITICAL', '--skip-dirs', '.terraform/modules/*/examples', '--exit-code', '1', '.']);
  assert.ok(!TRIVY_ARGS.includes('.terraform'), 'the modules themselves stay scanned (findings on our module calls must still fail)');
  assert.ok(!TRIVY_ARGS.some(a => /ignorefile|skip-files|--ignore-policy/.test(a)));
  assert.ok(!fs.existsSync(path.join(TF, '.trivyignore')) && !fs.existsSync(path.join(TF, '.trivyignore.yaml')), 'no blanket ignore file');
});

test('security.tf: the two findings are fixed (exact log-stream ARNs, exact KMS action); the only ignores are the reviewed two on module "eks"', () => {
  const sec = fs.readFileSync(path.join(TF, 'security.tf'), 'utf8');
  const trailLogs = sec.slice(sec.indexOf('data "aws_iam_policy_document" "trail_logs"'), sec.indexOf('resource "aws_iam_role" "trail_logs"'));
  assert.doesNotMatch(trailLogs, /log-stream:\*/);
  assert.match(trailLogs, /log-stream:\$\{local\.account\}_CloudTrail_\$\{r\}/);
  assert.doesNotMatch(trailLogs, /kms:GenerateDataKey\*/);
  assert.match(trailLogs, /"kms:GenerateDataKey", "kms:Decrypt"/);
  const all = ['main.tf', 'security.tf', 'variables.tf', 'outputs.tf'].map(f => fs.readFileSync(path.join(TF, f), 'utf8')).join('\n');
  const ignores = [...all.matchAll(/#\s*trivy:ignore:([A-Z0-9-]+)/g)].map(m => m[1]);
  assert.deepEqual(ignores.sort(), ['AVD-AWS-0040', 'AVD-AWS-0104']);
  const main = fs.readFileSync(path.join(TF, 'main.tf'), 'utf8');
  assert.match(main, /#trivy:ignore:AVD-AWS-0040\n#trivy:ignore:AVD-AWS-0104\nmodule "eks" \{/, 'bound to the module "eks" call only');
  assert.match(main, /AVD-AWS-0041 \(endpoint open to every address\) stays enforced/);
});

// ---- runner: local.tfvars, describe-cluster, sign-in errors -------------------------------------------------------
function fakeRun(answers) {
  const calls = [];
  return { calls, run: async (exe, args) => { calls.push([exe, ...args]); const a = answers.find(x => x.when(args)); return a ? a.result : { code: 0, stdout: '', stderr: '' }; } };
}
function tempTf(files = ['aws-demo.tfvars', 'local.tfvars']) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tfdir-'));
  for (const f of files) fs.writeFileSync(path.join(dir, f), '# test\n');
  return dir;
}
const runnerWith = (dir, run) => sharedRunner({ tfDir: dir, varFiles: ['aws-demo.tfvars', 'local.tfvars'], profile: 'cloudsentinel-admin', kubeContext: 'eks-test', alertEmailFile: '/nonexistent', repoRoot: REPO, run, tools: { terraform: 'terraform', aws: 'aws', trivy: 'trivy' } });

test('local.tfvars missing: a clear message that names scripts/init-local-tfvars.sh; nothing runs', async () => {
  const f = fakeRun([]);
  const r = runnerWith(tempTf(['aws-demo.tfvars']), f.run);
  await assert.rejects(r.preflight(), e => e.code === 'LOCAL_TFVARS_MISSING' && /local\.tfvars is missing: run scripts\/init-local-tfvars\.sh/.test(e.message));
  assert.deepEqual(f.calls, []);
  await runnerWith(tempTf(), f.run).preflight();
});

test('describe-cluster: ACTIVE / not found / expired sign-in / other error', async () => {
  const cases = [
    [{ code: 0, stdout: 'ACTIVE\n' }, 'ACTIVE'],
    [{ code: 254, stderr: 'An error occurred (ResourceNotFoundException) when calling the DescribeCluster operation: No cluster found for name: cloudsentinel-eks.' }, null],
  ];
  for (const [result, want] of cases) {
    const f = fakeRun([{ when: a => a[0] === 'eks', result }]);
    assert.equal(await runnerWith(tempTf(), f.run).clusterStatus(), want);
    assert.deepEqual(f.calls[0].slice(1, 7), ['eks', 'describe-cluster', '--region', 'ap-south-1', '--name', 'cloudsentinel-eks']);
  }
  const expired = fakeRun([{ when: () => true, result: { code: 255, stderr: 'An error occurred (ExpiredTokenException) when calling the DescribeCluster operation: The security token included in the request is expired' } }]);
  await assert.rejects(runnerWith(tempTf(), expired.run).clusterStatus(), e => e.code === 'AWS_LOGIN_EXPIRED' && /aws login --profile cloudsentinel-admin/.test(e.message) && !/ExpiredToken/.test(e.message));
  const other = fakeRun([{ when: () => true, result: { code: 255, stderr: 'Could not connect to the endpoint URL' } }]);
  await assert.rejects(runnerWith(tempTf(), other.run).clusterStatus(), e => e.code === 'SHARED_ENV_UNCHECKED');
});

test('a sign-in that expires during terraform apply is reported as "sign in again", not as Terraform text', async () => {
  const dir = tempTf();
  fs.writeFileSync(path.join(dir, 'shared.tfplan'), 'plan');
  const hash = require('node:crypto').createHash('sha256').update('plan').digest('hex');
  const f = fakeRun([{ when: a => a[0] === 'apply', result: { code: 1, stderr: 'Error: creating EKS Node Group: operation error EKS: CreateNodegroup, https response error StatusCode: 403, api error ExpiredTokenException: The security token included in the request is expired' } }]);
  await assert.rejects(runnerWith(dir, f.run).apply(hash), e => e.code === 'AWS_LOGIN_EXPIRED' && e.message === 'terraform apply failed: AWS sign-in needed: sign in again with aws login --profile cloudsentinel-admin, then retry; nothing was changed');
  const trivy = fakeRun([]);
  await runnerWith(dir, trivy.run).checks();
  assert.deepEqual(trivy.calls[0], ['trivy', ...TRIVY_ARGS]);
});

// ---- awsLogin ------------------------------------------------------------------------------------------------------
test('sign-in check: sts get-caller-identity per profile; names every expired profile; never returns the identity', async () => {
  const calls = [];
  const run = async (exe, args) => {
    calls.push(args);
    const p = args[args.indexOf('--profile') + 1];
    if (p === 'cloudsentinel-admin') return { code: 255, stderr: 'Error when retrieving token from sso: Token has expired and refresh failed' };
    if (p === 'offline') return { code: 255, stderr: 'Could not connect to the endpoint URL: "https://sts.ap-south-1.amazonaws.com/"' };
    return { code: 0, stdout: '61\n' };
  };
  const login = awsLogin({ run, aws: 'aws' });
  assert.deepEqual(await login.check(['cloudsentinel-dev', 'cloudsentinel-dev']), { ok: true, profiles: ['cloudsentinel-dev'] });
  assert.deepEqual(calls[0], ['sts', 'get-caller-identity', '--profile', 'cloudsentinel-dev', '--region', 'ap-south-1', '--query', 'length(Arn)', '--output', 'text']);
  await assert.rejects(login.check(['cloudsentinel-admin', 'cloudsentinel-dev']), e => e.code === 'AWS_LOGIN_EXPIRED'
    && e.message === 'AWS sign-in needed: sign in again with aws login --profile cloudsentinel-admin, then retry; nothing was changed');
  await assert.rejects(login.check(['offline']), e => e.code === 'AWS_LOGIN_UNCHECKED' && /could not check the AWS sign-in for offline/.test(e.message));
  await assert.rejects(login.check(['bad profile']), e => e.code === 'AWS_LOGIN_UNCHECKED');
  assert.equal(loginProblem('some other error', ['x']), null);
});

// ---- SharedEnvironment: preflight, unreachable vs missing, resume ---------------------------------------------------
function make({ reachable = false, cluster = null, login = null, runner: over = {} } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shared-safety-'));
  fs.writeFileSync(killFile(root), 'resting\n');
  let t = Date.parse('2026-11-30T00:00:00Z');
  const clock = { now: () => t, advance: ms => { t += ms; } };
  const kube = { up: reachable, async reachable() { return this.up; } };
  const calls = [];
  const runner = {
    async preflight() { calls.push('preflight'); if (over.preflight) return over.preflight(); },
    async clusterStatus() { calls.push('clusterStatus'); return typeof cluster === 'function' ? cluster() : cluster; },
    async plan() { calls.push('plan'); return { hash: 'f'.repeat(64), summary: FIXTURE.create }; },
    async checks() { calls.push('checks'); },
    async apply() { calls.push('apply'); if (over.apply) return over.apply(kube); kube.up = true; },
    async platform() { calls.push('platform'); if (over.platform) return over.platform(); },
    async destroyPlan() { calls.push('destroyPlan'); return { hash: 'e'.repeat(64), summary: FIXTURE.delete }; },
    async destroy() { calls.push('destroy'); kube.up = false; },
  };
  const loginState = { expired: false, checked: [] };
  const loginDep = login === false ? null : { async check(profiles) { loginState.checked.push(profiles); if (loginState.expired) throw safe(`AWS sign-in needed: sign in again with aws login --profile ${profiles[0]}, then retry; nothing was changed`, 'AWS_LOGIN_EXPIRED'); } };
  const shared = new SharedEnvironment({ file: path.join(root, 'shared-env', 'state.json'), runner, kube, login: loginDep, lease: new ApplyLease({ root, env: {}, log: {} }),
    now: clock.now, sleep: async ms => clock.advance(ms), log: {}, waitTries: 3, cfg: { sharedHourlyCost: 0.53, sharedIdleMinutes: 30, maxHourlyCost: 2, profile: 'cloudsentinel-admin' } });
  return { shared, calls, kube, root, clock, loginState, until: new Date(t + 4 * 3600e3).toISOString() };
}

test('the real resource set is created end to end: preflight, cluster missing, plan, checks, apply, platform', async () => {
  const s = make();
  const created = [];
  assert.deepEqual(await s.shared.ensure({ until: s.until, onCreating: async () => created.push('onCreating') }), { reused: false, created: true });
  assert.deepEqual(s.calls, ['preflight', 'clusterStatus', 'plan', 'checks', 'apply', 'platform']);
  assert.deepEqual(s.loginState.checked, [['cloudsentinel-admin']]);
  assert.equal(created.length, 1);
});

test('cluster exists but its API does not answer (public IP changed): nothing is created; clear problem on the status', async () => {
  const s = make({ cluster: 'ACTIVE' });
  let creating = 0;
  await assert.rejects(s.shared.ensure({ until: s.until, onCreating: async () => { creating += 1; } }),
    e => e.code === 'SHARED_ENV_UNREACHABLE' && /exists but its API does not answer from this machine: your public IP has probably changed\. Refresh api_public_cidrs: run scripts\/init-local-tfvars\.sh --force/.test(e.message));
  assert.deepEqual(s.calls, ['preflight', 'clusterStatus']);
  assert.equal(creating, 0, 'no "creating" email');
  const st = await s.shared.status();
  assert.equal(st.status, 'not running', 'status and phase untouched');
  assert.equal(st.problem.code, 'SHARED_ENV_UNREACHABLE');
  // A cluster being deleted or created by someone else: also nothing created.
  const busy = make({ cluster: 'DELETING' });
  await assert.rejects(busy.shared.ensure({ until: busy.until }), e => e.code === 'SHARED_ENV_BUSY' && /is DELETING; nothing was created/.test(e.message));
  assert.ok(!busy.calls.includes('plan'));
});

test('local.tfvars missing: refused before the cluster check and before anything else', async () => {
  const s = make({ runner: { preflight: () => { throw safe('terraform/environments/aws-demo/local.tfvars is missing: run scripts/init-local-tfvars.sh', 'LOCAL_TFVARS_MISSING'); } } });
  await assert.rejects(s.shared.ensure({ until: s.until }), e => e.code === 'LOCAL_TFVARS_MISSING');
  assert.deepEqual(s.calls, ['preflight']);
  assert.equal((await s.shared.status()).problem.code, 'LOCAL_TFVARS_MISSING');
});

test('expired sign-in: fails fast with the aws login command; an unfinished creation keeps its phase and resumes there', async () => {
  const s = make({ runner: { platform: () => { if (s.failPlatform) throw safe('helm install timed out'); } } });
  s.failPlatform = true;
  await assert.rejects(s.shared.ensure({ until: s.until }), /\(platform\): helm install timed out/);
  s.failPlatform = false; s.loginState.expired = true; s.calls.length = 0;
  await assert.rejects(s.shared.ensure({ until: s.until }), e => e.code === 'AWS_LOGIN_EXPIRED' && /aws login --profile cloudsentinel-admin/.test(e.message));
  assert.deepEqual(s.calls, ['preflight'], 'nothing planned, applied or installed');
  const st = await s.shared.status();
  assert.deepEqual([st.state, st.phase, st.problem.code], ['FAILED', 'platform', 'AWS_LOGIN_EXPIRED']);
  s.loginState.expired = false; s.calls.length = 0;
  assert.equal((await s.shared.ensure({ until: s.until })).created, true);
  assert.deepEqual(s.calls, ['preflight', 'platform'], 'continues at the failed step (no cluster check, plan or apply)');
  assert.equal((await s.shared.status()).problem, null);
});

test('a sign-in that expires during the apply: failed at apply with the friendly text; the next run plans and checks again', async () => {
  let expire = true;
  const s = make({ runner: { apply: kube => { if (expire) throw safe('terraform apply failed: AWS sign-in needed: sign in again with aws login --profile cloudsentinel-admin, then retry; nothing was changed', 'AWS_LOGIN_EXPIRED'); kube.up = true; } } });
  await assert.rejects(s.shared.ensure({ until: s.until }), e => e.code === 'AWS_LOGIN_EXPIRED' && /\(apply\): terraform apply failed: AWS sign-in needed/.test(e.message));
  assert.equal(fs.existsSync(killFile(s.root)), true, 'kill switch restored');
  const st = await s.shared.status();
  assert.deepEqual([st.state, st.phase, st.errorCode], ['FAILED', 'apply', 'AWS_LOGIN_EXPIRED']);
  expire = false; s.calls.length = 0;
  await s.shared.ensure({ until: s.until });
  assert.deepEqual(s.calls, ['preflight', 'plan', 'checks', 'apply', 'platform']);
});

test('shared destroy with an expired sign-in: nothing planned, reported with its code, retried once signed in', async () => {
  const s = make();
  await s.shared.ensure({ until: s.until });
  s.clock.advance(5 * 3600e3);
  s.loginState.expired = true; s.calls.length = 0;
  const r = await s.shared.sweep({ open: 0 });
  assert.equal(r.destroyed, false); assert.equal(r.code, 'AWS_LOGIN_EXPIRED');
  assert.ok(!s.calls.includes('destroyPlan'));
  assert.deepEqual([(await s.shared.status()).state, (await s.shared.status()).phase], ['FAILED', 'destroy']);
  s.loginState.expired = false;
  assert.deepEqual(await s.shared.sweep({ open: 0 }), { destroyed: true });
  assert.deepEqual(s.calls.slice(-3), ['preflight', 'destroyPlan', 'destroy']);
});

// ---- service: fail fast, emails, status API, destroy retry -------------------------------------------------------
const run = (id, extra = {}) => ({ id, project_id: 29, status: 'COMPLETED', stages_completed: PASSED_STAGES, failure_reason: null, source_commit: COMMIT, image_tag: `cloudsentinel/p-29:${id}`, promote_result: null, ...extra });
function world({ cluster = null, up = false } = {}) {
  const s = make({ cluster, reachable: up });
  const engine = fakeEngine();
  const kube = fakeKube();
  kube.reachable = async () => s.kube.up;
  const loginCalls = [];
  const f = setup({
    env: { INFRA_MAX_HOURLY_COST: '2' }, engine, kube, executions: [run(126)],
    deps: { shared: s.shared, login: { async check(profiles) { loginCalls.push(profiles); if (s.loginState.expired) throw safe(`AWS sign-in needed: sign in again with ${profiles.map(p => `aws login --profile ${p}`).join(' and ')}, then retry; nothing was changed`, 'AWS_LOGIN_EXPIRED'); } } },
  });
  f.store.saveConfirmation({ projectId: 29, userId: 3, architecture: 'one-tier', architectureKey: architectureKey(CLASSIFICATION) });
  return { ...f, s, loginCalls };
}

test('deploy with an expired sign-in: refused before anything is planned; owner and admin told what to run; status API says so', async () => {
  const w = world();
  w.s.loginState.expired = true;
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  assert.deepEqual(w.loginCalls[0], ['cloudsentinel-admin', 'cloudsentinel-dev']);
  assert.ok(!w.engine.calls.some(c => c.name === 'plan'), 'no project plan');
  assert.deepEqual(w.s.calls, [], 'no shared-environment step');
  const status = await w.service.status(await w.project(29));
  assert.equal(status.deployment.status, 'REFUSED');
  assert.match(status.deployment.error, /^AWS sign-in needed: sign in again with aws login --profile cloudsentinel-admin and aws login --profile cloudsentinel-dev/);
  assert.equal(status.progress.failed, true);
  assert.ok(sentTo(w.transport, ADMIN).some(m => m.subject === 'CloudSentinel: AWS sign-in needed' && /What to do: run the aws login command above/.test(m.text)));
  assert.ok(sentTo(w.transport, OWNER).some(m => /was not started/.test(m.subject) && /aws login --profile cloudsentinel-admin/.test(m.text)));
  // Signed in again: the next passing run deploys (creating the shared environment from the start).
  w.s.loginState.expired = false;
  w.store.executions?.push?.(run(127));
  await w.service.confirm(await w.project(29), 3);
  await settle(w.service);
  assert.equal((await w.service.status(await w.project(29))).deployment.status, 'ACTIVE');
  assert.deepEqual(w.s.calls, ['preflight', 'clusterStatus', 'plan', 'checks', 'apply', 'platform']);
});

test('cluster unreachable: the deployment is refused with the IP message; admin email "shared EKS cluster unreachable"', async () => {
  const w = world({ cluster: 'ACTIVE' });
  await w.service.onPipelineFinished({ projectId: 29, executionId: 126 });
  await settle(w.service);
  const status = await w.service.status(await w.project(29));
  assert.equal(status.deployment.status, 'REFUSED');
  assert.match(status.deployment.error, /your public IP has probably changed\. Refresh api_public_cidrs/);
  assert.equal(status.sharedEnvironment.problem.code, 'SHARED_ENV_UNREACHABLE');
  assert.deepEqual(status.progress.steps.map(x => `${x.key}:${x.state}`).slice(0, 2), ['plan:failed', 'checks:pending']);
  const mail = sentTo(w.transport, ADMIN).find(m => /shared EKS cluster unreachable/.test(m.subject));
  assert.ok(mail); assert.match(mail.text, /init-local-tfvars\.sh --force/); assert.match(mail.text, /never creates a second cluster/);
  assert.ok(!w.s.calls.includes('plan'));
});

test('project destroy with an expired sign-in: nothing touched, stays DESTROYING, retried by the timer once signed in', async () => {
  const w = world({ up: true });
  await w.service.confirm(await w.project(29), 3);
  await settle(w.service);
  assert.equal((await w.service.status(await w.project(29))).deployment.status, 'ACTIVE');
  w.s.loginState.expired = true;
  await assert.rejects(w.service.destroy(await w.project(29), { by: 'owner', actorId: 3 }), /Destroy failed: AWS sign-in needed/);
  assert.ok(!w.kube.calls.some(c => c[0] === 'removeServices'), 'no kubectl call');
  const d = (await w.service.status(await w.project(29))).deployment;
  assert.equal(d.status, 'DESTROYING'); assert.match(d.error, /aws login --profile cloudsentinel-admin/);
  assert.ok(sentTo(w.transport, OWNER).some(m => /FAILED/.test(m.subject) && /retried automatically every minute once the AWS sign-in works again/.test(m.text)));
  w.s.loginState.expired = false;
  await w.service.sweep();
  await settle(w.service);
  assert.equal((await w.service.status(await w.project(29))).deployment.status, 'DESTROYED');
});

// ---- progress list -------------------------------------------------------------------------------------------------
test('progress list: plan, checks, apply, platform install, deploy, load balancer with the current step', () => {
  const keys = p => p.steps.map(x => `${x.key}:${x.state}`).join(' ');
  assert.equal(progressOf({ deployment: { status: 'DESTROYED' } }), null);
  assert.equal(keys(progressOf({ deployment: { status: 'DEPLOYING', sharedEnv: 'creating' }, sharedEnvironment: { state: 'CREATING', phase: 'checks' } })),
    'plan:done checks:current apply:pending platform:pending deploy:pending load_balancer:pending');
  assert.equal(progressOf({ deployment: { status: 'DEPLOYING', sharedEnv: 'creating' }, sharedEnvironment: { state: 'CREATING', phase: 'wait' } }).current, 'platform');
  assert.equal(keys(progressOf({ deployment: { status: 'DEPLOYING', sharedEnv: 'running' } })),
    'plan:skipped checks:skipped apply:skipped platform:skipped deploy:current load_balancer:pending');
  assert.equal(keys(progressOf({ deployment: { status: 'ACTIVE', sharedEnv: 'created', liveUrl: null } })),
    'plan:done checks:done apply:done platform:done deploy:done load_balancer:current');
  const done = progressOf({ deployment: { status: 'ACTIVE', sharedEnv: 'created', liveUrl: 'http://x.elb.amazonaws.com' } });
  assert.equal(done.current, null); assert.ok(done.steps.every(x => x.state === 'done'));
  const failed = progressOf({ deployment: { status: 'REFUSED', sharedEnv: 'creating', error: 'the shared EKS environment could not be created (apply): x' }, sharedEnvironment: { state: 'FAILED', phase: 'apply' } });
  assert.equal(keys(failed), 'plan:done checks:done apply:failed platform:pending deploy:pending load_balancer:pending');
  assert.match(failed.detail, /\(apply\)/);
});

// ---- IAM: dev policy -----------------------------------------------------------------------------------------------
test('dev policy allows cloudtrail:LookupEvents (CLOUDTRAIL_ALERTS=on) read-only and stays under the 6144-character limit', () => {
  const policy = JSON.parse(fs.readFileSync(path.join(REPO, 'terraform/docs/policies/cloudsentinel-dev-container.json'), 'utf8'));
  const st = policy.Statement.find(s => s.Sid === 'CloudTrailLookupReadOnly');
  assert.deepEqual(st, { Sid: 'CloudTrailLookupReadOnly', Effect: 'Allow', Action: ['cloudtrail:LookupEvents'], Resource: '*' });
  assert.ok(!policy.Statement.some(s => s.Effect === 'Allow' && [].concat(s.Action).some(a => /^cloudtrail:(?!LookupEvents$)/.test(a))), 'no other CloudTrail action');
  assert.ok(JSON.stringify(policy).length <= 6144, 'managed policy size limit');
  const guard = JSON.parse(fs.readFileSync(path.join(REPO, 'terraform/docs/policies/cloudsentinel-dev-container-guardrails.json'), 'utf8'));
  assert.ok(guard.Statement.some(s => s.Sid === 'OnlyApSouth1' && s.Effect === 'Deny'), 'region still limited by the guardrails');
});
