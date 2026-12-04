'use strict';
// Explicit cluster targeting (services/kubeTargets.js, docs/kube-contexts.md): the DAST test environment always
// targets Minikube, whatever the kubectl current context is; the early check fails with a clear message when the
// context is missing or does not answer; EKS calls use their own kubeconfig file; nothing changes the current context.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn, spawnSync } = require('node:child_process');
const K = require('../services/kubeTargets');

const REPO = path.join(__dirname, '../..');

// ---- argument rewriting --------------------------------------------------------------------------------------------
test('dastRunner: every kubectl gets --context, minikube gets -p, helm gets --kube-context; config and other tools unchanged', async () => {
  const seen = [];
  const run = K.dastRunner(async (label, cmd, args) => { seen.push([cmd, ...args]); return ''; }, {});
  await run('a', 'kubectl', ['apply', '-n', 'ns', '-f', 'x']);
  await run('b', 'minikube', ['image', 'load', 'img:1']);
  await run('c', 'helm', ['upgrade', '--install', 'r', 'c']);
  await run('d', 'kubectl', ['config', 'get-contexts', '-o', 'name']);
  await run('e', 'docker', ['build', '.']);
  await run('f', '/usr/local/bin/kubectl', ['get', 'ns']);
  await run('g', 'kubectl', ['--context', 'minikube', 'get', 'ns']);
  assert.deepEqual(seen, [
    ['kubectl', '--context', 'minikube', 'apply', '-n', 'ns', '-f', 'x'],
    ['minikube', '-p', 'minikube', 'image', 'load', 'img:1'],
    ['helm', '--kube-context', 'minikube', 'upgrade', '--install', 'r', 'c'],
    ['kubectl', 'config', 'get-contexts', '-o', 'name'],
    ['docker', 'build', '.'],
    ['/usr/local/bin/kubectl', '--context', 'minikube', 'get', 'ns'],
    ['kubectl', '--context', 'minikube', 'get', 'ns'],
  ]);
});

test('settings: DAST_KUBE_CONTEXT / DAST_MINIKUBE_PROFILE, invalid values fall back; EKS kubeconfig file first only for the EKS context', () => {
  assert.equal(K.dastContext({}), 'minikube');
  assert.equal(K.dastContext({ DAST_KUBE_CONTEXT: 'dast-test' }), 'dast-test');
  assert.equal(K.dastContext({ DAST_KUBE_CONTEXT: 'bad context;rm' }), 'minikube');
  assert.equal(K.minikubeProfile({ DAST_KUBE_CONTEXT: 'dast-test' }), 'dast-test');
  assert.equal(K.minikubeProfile({ DAST_KUBE_CONTEXT: 'dast-test', DAST_MINIKUBE_PROFILE: 'p2' }), 'p2');
  assert.equal(K.minikubeViewContext({ DAST_KUBE_CONTEXT: 'dast-test' }), 'dast-test');
  assert.equal(K.minikubeViewContext({ DAST_KUBE_CONTEXT: 'dast-test', KUBERNETES_MINIKUBE_CONTEXT: 'mk' }), 'mk');
  assert.equal(K.eksContext({}), 'eks-cloudsentinel');
  const env = { HOME: '/home/u' };
  assert.equal(K.eksKubeconfigFile(env), '/home/u/.kube/cloudsentinel-eks.yaml');
  assert.equal(K.kubeconfigFor('eks-cloudsentinel', env), '/home/u/.kube/cloudsentinel-eks.yaml:/home/u/.kube/config');
  assert.equal(K.kubeconfigFor('minikube', env), '/home/u/.kube/config', 'Minikube calls never see the EKS file');
  assert.equal(K.eksKubeconfigFile({ HOME: '/home/u', EKS_KUBECONFIG: '~/k/eks.yaml' }), '/home/u/k/eks.yaml');
  assert.equal(K.eksKubeconfigFile({ HOME: '/home/u', EKS_KUBECONFIG: 'relative:path' }), '/home/u/.kube/cloudsentinel-eks.yaml');
});

// ---- the early check (mocked kubectl) ------------------------------------------------------------------------------
test('early check: a missing context fails at once with "DAST test cluster \'minikube\' is not reachable", non-retryable', async () => {
  const calls = [];
  const run = K.dastRunner(async (label, cmd, args) => { calls.push(args); if (args[0] === 'config') return 'eks-cloudsentinel\n'; return ''; }, {});
  await assert.rejects(K.assertDastCluster(run, undefined, {}), e =>
    e.code === 'DAST_CLUSTER_CONTEXT_MISSING' && e.nonRetryable === true
    && /^DAST test cluster 'minikube' is not reachable: there is no kubectl context named 'minikube'\. Start it with "minikube start -p minikube"/.test(e.message));
  assert.equal(calls.length, 1, 'no cluster call after the missing context');
});

test('early check: the context exists but get ns fails -> clear message (not "deploy failed after 2 attempts")', async () => {
  const run = K.dastRunner(async (label, cmd, args) => {
    if (args[0] === 'config') return 'minikube\neks-cloudsentinel\n';
    throw new Error('kubectl get ns failed (exit 1): The connection to the server 192.168.49.2:8443 was refused');
  }, {});
  await assert.rejects(K.assertDastCluster(run, undefined, {}), e =>
    e.code === 'DAST_CLUSTER_UNREACHABLE' && e.nonRetryable === true
    && /^DAST test cluster 'minikube' is not reachable: "kubectl --context minikube get ns" failed \(.*connection to the server.*refused\)\. Is Minikube running\?/.test(e.message));
});

// ---- real kubectl: current context = an unreachable EKS cluster, DAST still talks to Minikube ----------------------
function kubectlAvailable() { return spawnSync('kubectl', ['version', '--client'], { stdio: 'ignore' }).status === 0; }

test('with the current context on an unreachable cluster, the DAST check and calls still reach minikube (real kubectl)', { skip: !kubectlAvailable() && 'kubectl not installed' }, async () => {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url);
    const send = body => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(body)); };
    const p = req.url.split('?')[0];
    if (p === '/api') return send({ kind: 'APIVersions', versions: ['v1'], serverAddressByClientCIDRs: [{ clientCIDR: '0.0.0.0/0', serverAddress: '127.0.0.1' }] });
    if (p === '/apis') return send({ kind: 'APIGroupList', apiVersion: 'v1', groups: [] });
    if (p === '/api/v1') return send({ kind: 'APIResourceList', groupVersion: 'v1', resources: [{ name: 'namespaces', singularName: 'namespace', namespaced: false, kind: 'Namespace', verbs: ['get', 'list'], shortNames: ['ns'] }] });
    if (p === '/api/v1/namespaces') return send({ kind: 'NamespaceList', apiVersion: 'v1', metadata: {}, items: [{ metadata: { name: 'default' } }] });
    if (p === '/api/v1/namespaces/cloudsentinel-p-4') return send({ kind: 'Namespace', apiVersion: 'v1', metadata: { name: 'cloudsentinel-p-4' } });
    res.statusCode = 404; send({ kind: 'Status', status: 'Failure', code: 404 });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kctx-'));
  try {
    const port = server.address().port;
    fs.writeFileSync(path.join(dir, 'config'), [
      'apiVersion: v1', 'kind: Config', 'current-context: eks-cloudsentinel', 'preferences: {}',
      'clusters:', '- name: eks-cloudsentinel', '  cluster: {server: "https://127.0.0.1:1"}', `- name: minikube`, `  cluster: {server: "http://127.0.0.1:${port}"}`,
      'contexts:', '- name: eks-cloudsentinel', '  context: {cluster: eks-cloudsentinel, user: eks}', '- name: minikube', '  context: {cluster: minikube, user: mk}',
      'users:', '- name: eks', '  user: {token: not-a-real-token}', '- name: mk', '  user: {token: not-a-real-token}', '',
    ].join('\n'), { mode: 0o600 });
    const env = { PATH: process.env.PATH, HOME: dir, KUBECONFIG: path.join(dir, 'config') };
    // A runner with the same contract as deployment.js runCmd, on real kubectl.
    const execute = (label, cmd, args) => new Promise((resolve, reject) => {
      const p = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '';
      p.stdout.on('data', d => { out += d; }); p.stderr.on('data', d => { err += d; });
      p.on('close', code => (code === 0 ? resolve(out.trim()) : reject(new Error(`${label} failed (exit ${code}): ${err.trim()}`))));
    });
    // Precondition: the current context is the unreachable cluster, so an implicit call fails.
    assert.equal(String(await execute('current', 'kubectl', ['config', 'current-context'])), 'eks-cloudsentinel');
    await assert.rejects(execute('implicit', 'kubectl', ['--request-timeout=5s', 'get', 'ns']));
    // The DAST path: explicit context on every call.
    const run = K.dastRunner(execute, {});
    assert.deepEqual(await K.assertDastCluster(run, undefined, {}), { context: 'minikube' });
    const ns = JSON.parse(await run('kubectl get namespace', 'kubectl', ['get', 'namespace', 'cloudsentinel-p-4', '-o', 'json']));
    assert.equal(ns.metadata.name, 'cloudsentinel-p-4');
    assert.ok(hits.some(u => u.startsWith('/api/v1/namespaces')), 'the Minikube API server was used');
    assert.equal(String(await execute('current', 'kubectl', ['config', 'current-context'])), 'eks-cloudsentinel', 'the current context was not changed');
    // Without a minikube context the check names the problem.
    fs.writeFileSync(path.join(dir, 'config'), fs.readFileSync(path.join(dir, 'config'), 'utf8').replace(/- name: minikube\n  context: \{cluster: minikube, user: mk\}\n/, ''));
    await assert.rejects(K.assertDastCluster(run, undefined, {}), /^Error: DAST test cluster 'minikube' is not reachable: there is no kubectl context named 'minikube'|DAST test cluster 'minikube' is not reachable: there is no kubectl context named 'minikube'/);
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---- EKS: own kubeconfig file, never use-context ---------------------------------------------------------------------
test('shared environment platform step: update-kubeconfig --alias into the EKS file, no use-context, EKS file first in KUBECONFIG', async () => {
  const { sharedRunner } = require('../services/autoDeploy/sharedEnv');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eksk-'));
  const calls = [];
  const runner = sharedRunner({ tfDir: dir, varFiles: [], profile: 'cloudsentinel-admin', kubeContext: 'eks-cloudsentinel', alertEmailFile: '/nonexistent', repoRoot: REPO,
    tools: { terraform: 'terraform', aws: 'aws', trivy: 'trivy' }, eksKubeconfig: path.join(dir, 'kube', 'eks.yaml'),
    kubeconfigFor: ctx => (ctx === 'eks-cloudsentinel' ? `${path.join(dir, 'kube', 'eks.yaml')}:/home/u/.kube/config` : '/home/u/.kube/config'),
    run: async (exe, args, opts) => { calls.push({ exe, args, kubeconfig: opts.env.KUBECONFIG }); return { code: 0, stdout: exe === 'terraform' ? 'arn:aws:iam::123456789012:role/x' : '', stderr: '' }; } });
  await runner.platform();
  const all = calls.map(c => [c.exe, ...c.args].join(' '));
  assert.ok(!all.some(c => /use-context/.test(c)), 'never switches the current context');
  const kc = calls.find(c => c.args.includes('update-kubeconfig'));
  assert.deepEqual(kc.args.slice(kc.args.indexOf('--alias')), ['--alias', 'eks-cloudsentinel', '--kubeconfig', path.join(dir, 'kube', 'eks.yaml')]);
  assert.ok(calls.every(c => c.kubeconfig.startsWith(path.join(dir, 'kube', 'eks.yaml') + ':')), 'every step sees the EKS file first');
  assert.ok(fs.existsSync(path.join(dir, 'kube')), 'the directory of the EKS kubeconfig is created');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('nothing in the backend, scripts or k8s changes the kubectl current context; update-kubeconfig always writes its own file', () => {
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) { if (!['node_modules', '.terraform', 'test'].includes(e.name)) walk(p); } else if (/\.(js|sh|py)$/.test(e.name)) files.push(p); } };
  for (const d of ['backend/services', 'backend/routes', 'backend/scripts', 'scripts', 'k8s']) walk(path.join(REPO, d));
  const code = f => fs.readFileSync(f, 'utf8').split('\n').filter(l => !/^\s*(\/\/|#|\*)/.test(l)).join('\n');
  const offenders = files.filter(f => /config['",\s]+use-context|config use-context/.test(code(f)));
  assert.deepEqual(offenders.map(f => path.relative(REPO, f)), []);
  for (const f of files) {
    for (const m of code(f).matchAll(/update-kubeconfig[^\n]*/g)) assert.match(m[0], /--kubeconfig/, `${path.relative(REPO, f)}: ${m[0]}`);
  }
});

// The Minikube views use the expected context by name and accept any current context.
test('inventory and secret views accept a current context other than minikube', async () => {
  const { inventory } = require('../services/kubernetesInventory');
  const r = await inventory(13, [{ app_name: 'app' }], async a => {
    if (a[0] === 'config') return { 'current-context': 'eks-cloudsentinel', contexts: [{ name: 'eks-cloudsentinel', context: { cluster: 'arn:x' } }, { name: 'minikube', context: { cluster: 'minikube' } }] };
    assert.equal(a[1], 'minikube');
    const type = a[a.indexOf('get') + 1];
    if (type === 'namespaces') return { items: [{ metadata: { name: 'cloudsentinel-p-13', labels: { 'cloudsentinel.io/project-id': '13', 'app.kubernetes.io/managed-by': 'cloudsentinel' } } }] };
    return { items: [] };
  });
  assert.notEqual(r.status, 'not_connected');
  assert.equal(r.context, 'minikube');
});
