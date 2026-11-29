'use strict';
// Existing-file detection and NEEDS FIX validation (services/fileValidation.js) on the fixtures in
// test/fixtures/needs-fix: a broken Dockerfile, a broken Kubernetes manifest and broken Terraform, plus a clean repo.
// Parsers are tested on output captured from the real tools; when docker / kubectl / terraform are installed the
// real tools also run on the fixtures (offline: a Dockerfile parse error, a client dry-run without a cluster, and a
// terraform configuration without providers). No cluster, registry or cloud is contacted.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const V = require('../services/fileValidation');

const FX = path.join(__dirname, 'fixtures', 'needs-fix');
const has = bin => spawnSync('sh', ['-c', `command -v ${bin}`]).status === 0;
const copy = name => { const d = fs.mkdtempSync(path.join(os.tmpdir(), `nf-${name}-`)); fs.cpSync(path.join(FX, name), d, { recursive: true }); return d; };

// Captured from `docker build .` on fixtures/needs-fix/broken-dockerfile (BuildKit).
const DOCKER_OUT = `docker build failed (exit 1): #0 building with "default" instance using docker driver

#1 [internal] load build definition from Dockerfile
#1 transferring dockerfile: 196B done
#1 DONE 0.0s
Dockerfile:1
--------------------
   1 | >>> FORM python:3.11-slim
   2 |     WORKDIR /app
   3 |     COPY requirements.txt .
--------------------
ERROR: failed to build: failed to solve: dockerfile parse error on line 1: unknown instruction: FORM (did you mean FROM?)`;
// Captured from `kubectl create --dry-run=client -f k8s` on fixtures/needs-fix/broken-manifest without a cluster.
const KUBECTL_OUT = `kubectl security dry-run failed (exit 1): error parsing k8s/deployment.yaml: error converting YAML to JSON: yaml: line 17: did not find expected '-' indicator
error validating "k8s/service.yaml": error validating data: failed to download openapi: Get "http://localhost:8080/openapi/v2?timeout=32s": dial tcp 127.0.0.1:8080: connect: connection refused`;
// Captured from `terraform validate -json` on fixtures/needs-fix/broken-terraform.
const TF_JSON = { format_version: '1.0', valid: false, error_count: 2, warning_count: 0, diagnostics: [
  { severity: 'error', summary: 'Missing required argument', detail: 'The argument "value" is required, but no definition was found.', range: { filename: 'main.tf', start: { line: 5, column: 22 } } },
  { severity: 'error', summary: 'Unsupported argument', detail: 'An argument named "valeu" is not expected here. Did you mean "value"?', range: { filename: 'main.tf', start: { line: 6, column: 3 } } },
] };

test('detection: the repository\'s own Dockerfile, manifests and Terraform are found; missing ones are generated', () => {
  const clean = V.detect(path.join(FX, 'clean'));
  assert.equal(clean.dockerfile, 'existing'); assert.equal(clean.manifests, 'existing'); assert.equal(clean.terraform, 'existing');
  assert.deepEqual(clean.manifestFiles.sort(), ['k8s/deployment.yaml', 'k8s/service.yaml']);
  assert.deepEqual(clean.terraformDirs, ['infra']);
  assert.deepEqual(V.sources(clean), { dockerfile: 'existing', manifests: 'existing', terraform: 'existing' });
  const tfOnly = V.detect(path.join(FX, 'broken-terraform'));
  assert.deepEqual(V.sources(tfOnly), { dockerfile: 'generated', manifests: 'generated', terraform: 'existing' });
  const none = V.detect(path.join(FX, 'broken-dockerfile'));
  assert.deepEqual(V.sources(none), { dockerfile: 'existing', manifests: 'generated', terraform: 'none' });
  assert.equal(V.sources(none, { promoteTarget: 'eks' }).terraform, 'generated', 'EKS projects get the engine Terraform at Promote');
  // .terraform and generated output are never taken for the user's own files
  const d = copy('clean'); fs.mkdirSync(path.join(d, '.terraform', 'modules'), { recursive: true }); fs.writeFileSync(path.join(d, '.terraform', 'modules', 'x.tf'), '');
  assert.deepEqual(V.detect(d).terraformDirs, ['infra']);
});

test('broken Dockerfile: file, line, exact error and a plain-language hint', () => {
  const p = V.dockerProblem(DOCKER_OUT, fs.readFileSync(path.join(FX, 'broken-dockerfile', 'Dockerfile'), 'utf8'));
  assert.deepEqual([p.kind, p.file, p.line], ['dockerfile', 'Dockerfile', 1]);
  assert.match(p.error, /unknown instruction: FORM \(did you mean FROM\?\)/);
  assert.match(p.hint, /"FORM" is not a Dockerfile instruction/);
  assert.equal(V.isInfra(DOCKER_OUT), false);
  // without a "Dockerfile:N" marker the line is found from the instruction
  assert.equal(V.dockerProblem('unknown instruction: FORM', 'FORM python\nRUN x').line, 1);
  assert.match(V.dockerProblem('failed to compute cache key: "/requirements.txt": not found').hint, /COPY or ADD source does not exist/);
  assert.match(V.dockerProblem('pull access denied for nosuchimage, repository does not exist').hint, /base image/);
  assert.match(V.dockerProblem('process "/bin/sh -c npm ci" did not complete successfully: exit code: 1').hint, /RUN command failed/);
});

test('broken manifest: the parse error wins over unrelated connection noise; file and line from kubectl', () => {
  assert.equal(V.isInfra(KUBECTL_OUT), false, 'a YAML error in the output is the user\'s, even with a connection error next to it');
  const [p] = V.manifestProblems(KUBECTL_OUT, { repoDir: path.join(FX, 'broken-manifest'), files: ['k8s/deployment.yaml', 'k8s/service.yaml'] });
  assert.deepEqual([p.kind, p.file, p.line], ['manifest', 'k8s/deployment.yaml', 17]);
  assert.match(p.error, /^error parsing k8s\/deployment\.yaml: error converting YAML to JSON: yaml: line 17/);
  assert.match(p.hint, /indentation/);
  const [u] = V.manifestProblems('error validating "k8s/deployment.yaml": unknown field "spec.template.spec.containers[0].imagePullPolice"', { repoDir: path.join(FX, 'clean'), files: ['k8s/deployment.yaml'] });
  assert.equal(u.file, 'k8s/deployment.yaml'); assert.match(u.hint, /"spec\.template\.spec\.containers\[0\]\.imagePullPolice" is not a valid field/);
});

test('Kyverno denial on the user\'s manifests: one problem per rule, at the line that names the resource', () => {
  const problems = V.kyvernoProblems({ resources: ['Deployment/cloudsentinel-p-4/demo'], violations: [
    { policy: 'require-run-as-non-root', rule: 'run-as-non-root', message: 'Running as root is not allowed.' },
    { policy: 'require-requests-limits', rule: 'validate-resources', message: 'CPU and memory resource limits are required.' },
  ] }, { repoDir: path.join(FX, 'clean'), files: ['k8s/deployment.yaml', 'k8s/service.yaml'] });
  assert.equal(problems.length, 2);
  assert.deepEqual([problems[0].kind, problems[0].file, problems[0].line], ['kyverno', 'k8s/deployment.yaml', 4]);
  assert.match(problems[0].error, /require-run-as-non-root\/run-as-non-root: Running as root/);
  assert.match(problems[0].hint, /runAsNonRoot: true/);
  assert.match(problems[1].hint, /resources\.limits/);
});

test('broken Terraform: every terraform validate error with file, line and hint; infrastructure failures are skipped, not NEEDS FIX', async () => {
  const problems = V.terraformProblems(TF_JSON, 'infra');
  assert.deepEqual(problems.map(p => [p.file, p.line]), [['infra/main.tf', 5], ['infra/main.tf', 6]]);
  assert.match(problems[1].error, /Unsupported argument: An argument named "valeu"/);
  assert.match(problems[1].hint, /does not exist for the resource or block/);
  assert.deepEqual(V.terraformProblems({ valid: true, diagnostics: [] }, '.'), []);
  const calls = [];
  const fake = outputs => async (bin, args) => { calls.push(args[0]); return outputs[args[0]]; };
  const invalid = await V.terraformValidate('/repo', ['.'], { run: fake({ init: { code: 0, stdout: '', stderr: '' }, validate: { code: 1, stdout: JSON.stringify(TF_JSON), stderr: '' } }) });
  assert.equal(invalid.status, 'invalid'); assert.equal(invalid.problems.length, 2); assert.equal(invalid.problems[0].file, 'main.tf');
  const offline = await V.terraformValidate('/repo', ['.'], { run: fake({ init: { code: 1, stdout: '', stderr: 'Error: Failed to query available provider packages: could not connect to registry.terraform.io' } }) });
  assert.equal(offline.status, 'skipped'); assert.equal(offline.problems.length, 0); assert.match(offline.reason, /providers could not be downloaded/);
  const missing = await V.terraformValidate('/repo', ['.'], { run: fake({ init: { code: 127, stdout: '', stderr: 'spawn terraform ENOENT' } }) });
  assert.equal(missing.status, 'skipped');
  const syntax = await V.terraformValidate('/repo', ['net'], { run: fake({ init: { code: 1, stdout: '', stderr: 'Error: Terraform encountered problems during initialisation\n\nError: Argument or block definition required\n\n  on main.tf line 3:\n   3: resource\n\nAn argument or block definition is required here.' }, validate: { code: 1, stdout: 'not json', stderr: '' } }) });
  assert.match(syntax.problems[0].error, /^Argument or block definition required: An argument or block definition is required here\./);
  assert.deepEqual([syntax.status, syntax.problems[0].file, syntax.problems[0].line], ['invalid', 'net/main.tf', 3]);
});

test('NeedsFixError: code NEEDS_FIX, never retried, problems kept', () => {
  const e = new V.NeedsFixError([V.dockerProblem(DOCKER_OUT)]);
  assert.equal(e.code, 'NEEDS_FIX'); assert.equal(e.nonRetryable, true); assert.equal(e.problems.length, 1);
  assert.match(e.message, /^Needs fix: Dockerfile:1 /);
  assert.equal(V.isInfra('docker build failed (exit 1): Cannot connect to the Docker daemon at unix:///var/run/docker.sock'), true);
  assert.equal(V.isInfra('pip install: Temporary failure in name resolution'), true);
});

test('real terraform on the broken and the clean fixture (offline, no providers)', { skip: !has('terraform') && 'terraform not installed' }, async () => {
  const broken = copy('broken-terraform'), clean = copy('clean');
  try {
    const r = await V.terraformValidate(broken, ['.']);
    assert.equal(r.status, 'invalid');
    assert.ok(r.problems.some(p => p.file === 'main.tf' && p.line === 6 && /Unsupported argument/.test(p.error)), JSON.stringify(r.problems));
    const ok = await V.terraformValidate(clean, ['infra']);
    assert.equal(ok.status, 'valid'); assert.equal(ok.problems.length, 0);
  } finally { fs.rmSync(broken, { recursive: true, force: true }); fs.rmSync(clean, { recursive: true, force: true }); }
});

test('real docker build on the broken Dockerfile (parse error, nothing pulled)', { skip: (!has('docker') || spawnSync('docker', ['info'], { stdio: 'ignore' }).status !== 0) && 'docker not available' }, () => {
  const r = spawnSync('docker', ['build', '-t', 'cloudsentinel-needs-fix-test:1', '.'], { cwd: path.join(FX, 'broken-dockerfile'), encoding: 'utf8', timeout: 120000 });
  assert.notEqual(r.status, 0);
  const p = V.dockerProblem(`docker build failed (exit 1): ${r.stderr || r.stdout}`, fs.readFileSync(path.join(FX, 'broken-dockerfile', 'Dockerfile'), 'utf8'));
  assert.equal(p.line, 1); assert.match(p.error, /unknown instruction: FORM/); assert.equal(V.isInfra(r.stderr), false);
});

test('real kubectl client dry-run on the broken manifest (no cluster)', { skip: !has('kubectl') && 'kubectl not installed' }, () => {
  const r = spawnSync('kubectl', ['create', '--dry-run=client', '-f', 'k8s', '-o', 'json'], { cwd: path.join(FX, 'broken-manifest'), encoding: 'utf8', timeout: 60000, env: { ...process.env, KUBECONFIG: '/dev/null' } });
  assert.notEqual(r.status, 0);
  const text = `kubectl security dry-run failed (exit 1): ${r.stderr}`;
  assert.equal(V.isInfra(text), false);
  const [p] = V.manifestProblems(text, { repoDir: path.join(FX, 'broken-manifest'), files: ['k8s/deployment.yaml', 'k8s/service.yaml'] });
  assert.equal(p.file, 'k8s/deployment.yaml'); assert.equal(p.line, 17); assert.match(p.error, /did not find expected '-' indicator/);
});

test('IaC stage scans whichever files are used: generated Dockerfile/manifests only where the repository has none', () => {
  const { materializeForScan } = require('../services/deployment');
  const own = copy('clean'), bare = copy('broken-terraform');
  try {
    const before = fs.readFileSync(path.join(own, 'Dockerfile'), 'utf8');
    assert.deepEqual(materializeForScan(own, { projectId: 29, projectName: 'demo' }), { dockerfile: 'existing', manifests: 'existing', terraform: 'existing' });
    assert.equal(fs.readFileSync(path.join(own, 'Dockerfile'), 'utf8'), before, 'the user\'s Dockerfile is not touched');
    assert.equal(fs.existsSync(path.join(own, 'k8s-generated')), false);
    assert.deepEqual(materializeForScan(bare, { projectId: 29, projectName: 'demo', promoteTarget: 'eks' }), { dockerfile: 'generated', manifests: 'generated', terraform: 'existing' });
    assert.match(fs.readFileSync(path.join(bare, 'Dockerfile'), 'utf8'), /^FROM python:3\.11-slim/);
    assert.match(fs.readFileSync(path.join(bare, 'k8s-generated', 'deployment.yaml'), 'utf8'), /kind: Deployment/);
    assert.equal(V.detect(bare).terraformDirs.length, 1, 'generated output is not taken for the user\'s Terraform');
  } finally { fs.rmSync(own, { recursive: true, force: true }); fs.rmSync(bare, { recursive: true, force: true }); }
});
