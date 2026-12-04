'use strict';
// Per-component pipeline (docs/three-tier.md): a repository with frontend/ (nginx, static files, own Dockerfile, no
// package.json) and backend/ (Express + pg, own Dockerfile) is detected as three-tier, built as one image per
// component from its own folder, every image Trivy-scanned, both deployed to the Minikube DAST namespace (backend
// ClusterIP, frontend NodePort, BACKEND_URL with the port), and promoted to EKS one image per component.
// Single-image repositories (root Dockerfile) must behave exactly as before.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const W = require('../services/eksWorkload');
const multi = require('../services/multiComponentDeploy');
const { analyze } = require('../services/repositoryArchitecture');
const { generateEksManifests } = require('../services/eksManifests');
const { generateK8sManifests } = require('../services/deployment');
const P = require('../services/promoteStage');

const FIX = path.resolve(__dirname, '../../test-fixtures');
const THREE = path.join(FIX, 'cloudsentinel-test-three-tier-docker');
const mem = (files, code = {}) => ({ commit: 'c'.repeat(40), files, code, paths: [...Object.keys(files), ...Object.keys(code)] });
const pkg = deps => JSON.stringify({ scripts: { start: 'node server.js' }, dependencies: deps });
const by = c => Object.fromEntries(c.components.map(x => [x.name, x]));

// ---- detection -----------------------------------------------------------------------------------------------
test('a sub-folder with its own Dockerfile and no package.json is the frontend; three-tier = frontend + backend + RDS', async () => {
  const c = W.classify(await W.localSource(THREE));
  assert.equal(c.result, 'CONTAINER'); assert.equal(c.architecture, 'three-tier');
  assert.deepEqual(c.database, { engine: 'postgres', name: 'app' });
  const { frontend, backend } = by(c);
  assert.deepEqual([frontend.dir, frontend.stack, frontend.port, frontend.public, frontend.dockerfile], ['frontend', 'static', 8080, true, 'repository']);
  assert.deepEqual([backend.dir, backend.stack, backend.port, backend.public, backend.dockerfile], ['backend', 'node', 3000, false, 'repository']);
  assert.equal(frontend.healthPath, '/health'); assert.equal(backend.healthPath, '/health');
  assert.equal(frontend.backendPort, 3000); assert.equal(frontend.nginxTemplates, true);
  assert.deepEqual(backend.dbEnv, ['DB_HOST', 'DB_NAME', 'DB_PASSWORD', 'DB_PORT', 'DB_USER']);
  assert.equal(backend.usesDatabase, true); assert.equal(frontend.usesDatabase, false);
  assert.deepEqual(frontend.secretKeys, []); assert.deepEqual(backend.secretKeys, []);
  assert.deepEqual(Object.keys(W.buildTfvars(60, c).components).sort(), ['backend', 'frontend']);
});

test('the advisory repository analysis also says three-tier for the sub-folder layout', async () => {
  const s = await W.localSource(THREE);
  const a = analyze(s.files);
  assert.equal(a.architecture, 'three-tier'); assert.deepEqual(a.databases, ['PostgreSQL']);
});

test('a backend folder without its own Dockerfile still works (generated from its package.json)', async () => {
  const s = await W.localSource(THREE);
  const files = Object.fromEntries(Object.entries(s.files).filter(([k]) => k !== 'backend/Dockerfile'));
  const c = W.classify({ ...s, files, code: s.code, paths: s.paths.filter(p => p !== 'backend/Dockerfile') });
  assert.equal(c.architecture, 'three-tier'); assert.equal(by(c).backend.dockerfile, 'generated'); assert.equal(by(c).frontend.dockerfile, 'repository');
});

// ---- the regression line: single-image repositories ----------------------------------------------------------
test('a root Dockerfile always means one image: a sub-folder nginx Dockerfile changes nothing', () => {
  const base = { 'package.json': pkg({ express: '4', pg: '8' }), Dockerfile: 'FROM node:22-alpine\nEXPOSE 3000\nUSER node\n' };
  const withSub = { ...base, 'docs/Dockerfile': 'FROM nginx:1.27\nEXPOSE 8080\n' };
  const one = W.classify(mem(base)), two = W.classify(mem(withSub));
  assert.equal(two.architecture, 'two-tier'); assert.deepEqual(two.components, one.components); assert.equal(two.analysis.architecture, one.analysis.architecture);
});

test('a root application manifest keeps the single-image classification (an unrelated tools/ Dockerfile is ignored)', () => {
  const c = W.classify(mem({ 'package.json': pkg({ express: '4', pg: '8' }), 'tools/Dockerfile': 'FROM nginx:1.27\nEXPOSE 8080\n' }));
  assert.equal(c.architecture, 'two-tier'); assert.deepEqual(c.components.map(x => x.name), ['app']);
  assert.equal(c.components[0].healthPath, undefined);
});

test('single-image components carry no per-component fields: their manifests are byte-for-byte what they were', async () => {
  for (const name of ['cloudsentinel-test-flask-postgres', 'cloudsentinel-test-python-clean', 'cloudsentinel-test-node-clean']) {
    const c = W.classify(await W.localSource(path.join(FIX, name)));
    for (const x of c.components) { assert.equal(x.healthPath, undefined, name); assert.equal(x.backendPort, undefined, name); assert.equal(x.nginxTemplates, undefined, name); }
  }
  const mk = generateK8sManifests('demo', 'cloudsentinel-p-5:abc', 8080, 'python', 'cloudsentinel-p-5');
  assert.match(mk.deployment, /readinessProbe:\n\s+httpGet:\n\s+path: \/\n/); assert.match(mk.service, /port: 80\n/); assert.match(mk.service, /type: NodePort/);
  assert.doesNotMatch(mk.deployment, /BACKEND_URL|nginx-conf-d/);
});

test('multi-component detection is off for single-image repositories (root Dockerfile, two-tier samples)', async () => {
  assert.equal(await multi.detect(path.join(FIX, 'cloudsentinel-test-flask-postgres')), null);
  assert.equal(await multi.detect(path.join(FIX, 'cloudsentinel-test-python-clean')), null);
  assert.equal(await multi.detect(path.join(FIX, 'cloudsentinel-test-static-site')), null);
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cs-3t-'));
  try { fs.cpSync(THREE, root, { recursive: true }); fs.writeFileSync(path.join(root, 'Dockerfile'), 'FROM nginx:1.27\n'); assert.equal(await multi.detect(root), null); } finally { fs.rmSync(root, { recursive: true, force: true }); }
  assert.ok((await multi.detect(THREE)).classification.components.length === 2);
});

// ---- Minikube manifests --------------------------------------------------------------------------------------
test('Minikube: backend is ClusterIP on its own port, frontend NodePort with BACKEND_URL including the port', async () => {
  const { classification } = await multi.detect(THREE);
  const specs = multi.specsFor(classification, { projectId: 4, namespace: 'cloudsentinel-p-4', imageOf: c => `cloudsentinel-p4-${c.name}:t1`, generateK8sManifests });
  const f = specs.find(s => s.c.name === 'frontend'), b = specs.find(s => s.c.name === 'backend');
  assert.equal(f.appName, 'p4-frontend'); assert.equal(b.appName, 'p4-backend');
  assert.match(b.service, /type: ClusterIP/); assert.match(b.service, /port: 3000\n\s+targetPort: 3000/);
  assert.match(f.service, /type: NodePort/); assert.match(f.service, /port: 80\n\s+targetPort: 8080/);
  assert.match(f.deployment, /name: BACKEND_URL\n\s+value: "http:\/\/p4-backend\.cloudsentinel-p-4\.svc\.cluster\.local:3000"/);
  assert.match(f.deployment, /name: BACKEND_HOST\n\s+value: "p4-backend\.cloudsentinel-p-4\.svc\.cluster\.local"/);
  assert.match(f.deployment, /name: BACKEND_PORT\n\s+value: "3000"/);
  for (const s of specs) { assert.match(s.deployment, /path: \/health\n\s+port: (8080|3000)/); assert.match(s.deployment, /readOnlyRootFilesystem: true/); assert.doesNotMatch(s.deployment, /envFrom/); }
  assert.match(f.deployment, /mountPath: \/etc\/nginx\/conf\.d/); assert.doesNotMatch(b.deployment, /nginx/);
  assert.doesNotMatch(b.deployment, /BACKEND_URL/);
});

// ---- Deploy stage with fakes ---------------------------------------------------------------------------------
const dbPath = require.resolve('../db'), gitPath = require.resolve('../services/gitHelper'), deploymentPath = require.resolve('../services/deployment');
const axiosPath = require.resolve('axios'), multiPath = require.resolve('../services/multiComponentDeploy');
const mock = (p, exports) => { require.cache[p] = { id: p, filename: p, loaded: true, exports, children: [], paths: [] }; };
test.afterEach(() => { for (const p of [dbPath, gitPath, deploymentPath, axiosPath, multiPath]) delete require.cache[p]; });
const NS = 'cloudsentinel-p-4', SHA = 'a'.repeat(40);
const hex = ch => 'sha256:' + ch.repeat(64);

function harness({ repo = THREE, trivy = () => ({ Results: [] }) } = {}) {
  for (const p of [dbPath, gitPath, deploymentPath, axiosPath, multiPath]) delete require.cache[p]; // a fresh deployment module per harness
  const queries = [], calls = [], http = [], refs = {}, manifests = {};
  const ids = { frontend: hex('f'), backend: hex('b') };
  mock(dbPath, { query: async (sql, params) => {
    queries.push({ sql, params });
    if (sql.includes('INSERT INTO image_scans')) return { rows: [{ id: 700 + queries.filter(q => q.sql.includes('INSERT INTO image_scans')).length }], rowCount: 1 };
    if (sql.includes('INSERT INTO deployment_history')) return { rows: [{ id: 801 }], rowCount: 1 };
    if (sql.includes('FROM pipeline_executions')) return { rows: [{ id: 134 }] };
    if (sql.includes('SELECT id, name')) return { rows: [{ id: 4, name: 'Demo', repo_url: 'https://example.invalid/repo.git', is_private: false, promote_target: 'eks' }] };
    return { rows: [], rowCount: 1 };
  } });
  mock(gitPath, { resolveCloneUrl: () => 'https://example.invalid/repo.git', redactGitCredentials: v => String(v || ''), gitCloneAsync: async (_u, dir) => fs.cpSync(repo, dir, { recursive: true }) });
  mock(axiosPath, { get: async url => { http.push(url); return { status: 200 }; } });
  const { deployProject } = require('../services/deployment');
  const nameOf = s => /p4-(frontend|backend)/.exec(s)?.[1] || /(frontend|backend)/.exec(s)?.[1] || 'single'; // 'single' = one image from the root
  const appOf = n => (n === 'single' ? 'demo' : `p4-${n}`);
  const sec = { privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } };
  const dep = (app, image) => ({ kind: 'Deployment', metadata: { name: app, namespace: NS, generation: 2, uid: `uid-${app}`, annotations: { 'deployment.kubernetes.io/revision': '3' } },
    spec: { replicas: 1, template: { spec: { automountServiceAccountToken: false, securityContext: { runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: { type: 'RuntimeDefault' } }, containers: [{ name: app, image, securityContext: sec }] } } },
    status: { observedGeneration: 2, updatedReplicas: 1, readyReplicas: 1, availableReplicas: 1, unavailableReplicas: 0 } });
  const runCmd = async (label, cmd, args, cwd) => {
    calls.push({ label, cmd, args, cwd });
    const after = (a, k) => a[a.indexOf(k) + 1];
    switch (label) {
      case 'kubectl config get-contexts': return 'minikube';
      case 'kubectl get namespace': return JSON.stringify({ metadata: { name: NS, labels: { 'app.kubernetes.io/managed-by': 'cloudsentinel', 'cloudsentinel.io/project-id': '4' } } });
      case 'git source commit': return SHA;
      case 'kubectl security dry-run': { const dir = args[args.indexOf('-f') + 1], n = nameOf(path.basename(dir)); if (n !== 'single') manifests[n] = { deployment: fs.readFileSync(path.join(dir, 'deployment.yaml'), 'utf8'), service: fs.readFileSync(path.join(dir, 'service.yaml'), 'utf8') }; return JSON.stringify({ kind: 'List', items: [dep(appOf(n), 'placeholder'), { kind: 'Service', metadata: { name: appOf(n), namespace: NS } }] }); }
      case 'docker build': refs[nameOf(after(args, '-t'))] = after(args, '-t'); return 'built';
      case 'docker image inspect': return ids[nameOf(args[args.length - 1])] || hex('d');
      case 'trivy image scan': return JSON.stringify(trivy(args[args.length - 1]));
      case 'kubectl get deployment': { const app = args[args.indexOf('deployment') + 1]; return JSON.stringify(dep(app, refs[nameOf(app)])); }
      case 'kubectl get replicasets': { const app = after(args, '-l').replace('app=', ''); return JSON.stringify({ items: [{ metadata: { name: `${app}-h1`, labels: { app, 'pod-template-hash': 'h1' }, annotations: { 'deployment.kubernetes.io/revision': '3' }, ownerReferences: [{ kind: 'Deployment', uid: `uid-${app}` }] } }] }); }
      case 'kubectl get deployed pods': { const app = after(args, '-l').split(',')[0].replace('app=', ''); return JSON.stringify({ items: [{ metadata: { labels: { app, 'pod-template-hash': 'h1' } }, spec: { containers: [{ name: app, image: refs[nameOf(app)] }] }, status: { phase: 'Running', containerStatuses: [{ name: app, ready: true, imageID: `docker://${ids[nameOf(app)] || hex('d')}` }] } }] }); }
      case 'kubectl get service': return JSON.stringify({ metadata: { name: args[args.indexOf('service') + 1], namespace: NS }, spec: { type: 'NodePort', ports: [{ nodePort: 30123 }] } });
      case 'minikube ip': return '192.168.49.2';
      default: return 'ok';
    }
  };
  const run = (extra = {}) => deployProject(4, 9, { runCmd, executionId: 134, attempt: 1, now: 1700000000000, nonce: 'abcdef123456', ...extra });
  return { run, runCmd, queries, calls, http, refs, ids, manifests, labels: l => calls.filter(c => c.label === l) };
}

test('Deploy: one image per component from its own folder, each Trivy-scanned, both deployed, DAST target is the frontend', async () => {
  const h = harness(), r = await h.run();
  const builds = h.labels('docker build');
  assert.equal(builds.length, 2);
  for (const b of builds) { assert.deepEqual(b.args.slice(0, 1), ['build']); assert.equal(b.args[b.args.length - 1], '.'); }
  assert.deepEqual(builds.map(b => path.basename(b.cwd)).sort(), ['backend', 'frontend']);
  assert.deepEqual(builds.map(b => path.basename(b.cwd)), ['backend', 'frontend']); // backend first
  assert.equal(h.refs.frontend, 'cloudsentinel-p4-frontend:run-134-attempt-1-loyw3v28-abcdef123456');
  assert.equal(h.refs.backend, 'cloudsentinel-p4-backend:run-134-attempt-1-loyw3v28-abcdef123456');
  // the Trivy image gate runs on every image and each scan is recorded
  assert.deepEqual(h.labels('trivy image scan').map(c => c.args[c.args.length - 1]).sort(), Object.values(h.refs).sort());
  assert.equal(h.queries.filter(q => q.sql.includes('INSERT INTO image_scans')).length, 2);
  assert.deepEqual(h.labels('minikube image load').map(c => c.args[c.args.length - 1]).sort(), Object.values(h.refs).sort());
  // both applied (backend first), both rollouts awaited, readiness checked on the frontend URL
  assert.deepEqual(h.labels('kubectl rollout status').map(c => c.args.find(a => a.startsWith('deployment/'))), ['deployment/p4-backend', 'deployment/p4-frontend']);
  assert.equal(h.labels('kubectl apply').filter(c => c.args.includes('--namespace')).length >= 2, true);
  assert.deepEqual(h.http, ['http://192.168.49.2:30123/health']);
  assert.equal(r.stagingUrl, 'http://192.168.49.2:30123');
  assert.deepEqual(r.components.map(c => [c.name, c.localImageId]), [['backend', hex('b')], ['frontend', hex('f')]]);
  assert.deepEqual(r.imageIds, { backend: hex('b'), frontend: hex('f') }); assert.equal(r.localImageId, hex('f')); assert.equal(r.sourceCommit, SHA);
  const rec = h.queries.find(q => q.sql.includes('INSERT INTO deployment_history'));
  assert.equal(rec.params[3], 'http://192.168.49.2:30123'); assert.equal(rec.params[6], 'p4-frontend');
  assert.equal(rec.params[7], `${h.refs.frontend},${h.refs.backend}`); // frontend first, comma separated
  assert.ok(rec.params[7].length <= 200);
  assert.ok(h.queries.some(q => q.sql.includes('UPDATE projects SET target_url') && q.params[0] === 'http://192.168.49.2:30123'));
});

test('Deploy: what is applied has the right env, probe, service type and ports for each component', async () => {
  const h = harness(); await h.run();
  const { frontend, backend } = h.manifests;
  assert.match(backend.service, /type: ClusterIP/); assert.match(backend.service, /port: 3000\n\s+targetPort: 3000/);
  assert.match(frontend.service, /type: NodePort/);
  assert.match(frontend.deployment, /name: BACKEND_URL\n\s+value: "http:\/\/p4-backend\.cloudsentinel-p-4\.svc\.cluster\.local:3000"/);
  assert.match(frontend.deployment, new RegExp(`image: ${h.refs.frontend}`)); assert.match(backend.deployment, new RegExp(`image: ${h.refs.backend}`));
  assert.match(backend.deployment, /readinessProbe:\n\s+httpGet:\n\s+path: \/health\n\s+port: 3000/);
  assert.match(frontend.deployment, /readinessProbe:\n\s+httpGet:\n\s+path: \/health\n\s+port: 8080/);
  assert.doesNotMatch(backend.deployment, /BACKEND_URL/);
});

test('Deploy: ANY blocked image fails the run, every scan is still recorded, nothing is applied', async () => {
  const crit = { Results: [{ Class: 'os-pkgs', Type: 'alpine', Vulnerabilities: [{ VulnerabilityID: 'CVE-2099-1', Severity: 'CRITICAL', PkgName: 'musl', InstalledVersion: '1', FixedVersion: '2' }] }] };
  for (const blocked of ['frontend', 'backend']) {
    const h = harness({ trivy: tag => (tag.includes(`-${blocked}:`) ? crit : { Results: [] }) });
    await assert.rejects(h.run(), e => { assert.equal(e.code, 'IMAGE_SECURITY_GATE_BLOCKED'); assert.equal(e.nonRetryable, true); assert.match(e.message, new RegExp(`^${blocked}: Container image security gate blocked`)); return true; });
    assert.equal(h.queries.filter(q => q.sql.includes('INSERT INTO image_scans')).length, 2, 'both images scanned');
    assert.equal(h.labels('trivy image scan').length, 2);
    assert.equal(h.labels('minikube image load').length, 0); assert.equal(h.labels('kubectl rollout restart').length, 0);
    assert.ok(h.queries.some(q => q.sql.includes('INSERT INTO deployment_history') && q.sql.includes("'FAILED'")), 'failure recorded');
  }
});

test('Deploy: a scanner failure on one image also fails the run', async () => {
  const h = harness({ trivy: tag => { if (tag.includes('-backend:')) throw new Error('trivy exploded'); return { Results: [] }; } });
  await assert.rejects(h.run(), /backend: .*trivy exploded|backend: Trivy image scan returned invalid JSON/);
  assert.equal(h.labels('minikube image load').length, 0);
});

test('Deploy: a failing build of a repository Dockerfile is NEEDS_FIX for that folder\'s Dockerfile', async () => {
  const h = harness();
  const runCmd = async (label, cmd, args, cwd) => {
    if (label === 'docker build' && path.basename(cwd) === 'frontend') throw new Error('docker build failed (exit 1): COPY failed: file not found in build context');
    return h.runCmd(label, cmd, args, cwd);
  };
  await assert.rejects(h.run({ runCmd }), e => {
    assert.equal(e.code, 'NEEDS_FIX');
    assert.deepEqual(e.problems.map(p => [p.kind, p.file]), [['dockerfile', 'frontend/Dockerfile']]);
    return true;
  });
  assert.equal(h.labels('trivy image scan').length, 0); assert.equal(h.labels('minikube image load').length, 0);
});

// ---- single-image repository through the same Deploy stage ----------------------------------------------------
test('Deploy: a repository with a root Dockerfile is built once from the root and scanned once (unchanged path)', async () => {
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cs-single-'));
  try {
    fs.cpSync(path.join(FIX, 'cloudsentinel-test-python-clean'), root, { recursive: true });
    assert.ok(fs.existsSync(path.join(root, 'Dockerfile')));
    const h = harness({ repo: root });
    const r = await h.run();
    const builds = h.labels('docker build');
    assert.equal(builds.length, 1); assert.deepEqual(builds[0].args, ['build', '-t', 'cloudsentinel-p4:run-134-attempt-1-loyw3v28-abcdef123456', '.']);
    assert.match(builds[0].cwd, /4-deploy-/); assert.equal(path.basename(builds[0].cwd).includes('frontend'), false);
    assert.equal(h.labels('trivy image scan').length, 1); assert.equal(h.labels('minikube image load').length, 1);
    assert.equal(r.components, undefined); assert.equal(r.imageIds, undefined); assert.equal(r.safeAppName, 'demo');
    assert.equal(r.imageTag, 'cloudsentinel-p4:run-134-attempt-1-loyw3v28-abcdef123456'); assert.equal(r.stagingUrl, 'http://192.168.49.2:30123');
    assert.deepEqual(h.http, ['http://192.168.49.2:30123']);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

// ---- EKS manifests ---------------------------------------------------------------------------------------------
const ACCOUNT = W.ACCOUNT, REG = W.ECR_HOST; // taken from the module, never written out in this file
const outputs = (id, c) => ({ repository_url: `${REG}/cloudsentinel/p-${id}-${c}`, role_arn: `arn:aws:iam::${ACCOUNT}:role/cloudsentinel-p${id}-${c}-irsa`, secret_name: `cloudsentinel/p-${id}/${c}`, service_account: `p${id}-${c}`, namespace: `cloudsentinel-p-${id}` });
const dbOut = { address: 'cloudsentinel-p60-db.abcdefghij12.ap-south-1.rds.amazonaws.com', port: 5432, db_name: 'app', engine: 'postgres', master_user_secret_arn: `arn:aws:secretsmanager:ap-south-1:${ACCOUNT}:secret:rds!db-0123456789abcdef0123456789abcdef0123-AbCdEf` };

test('EKS: frontend LoadBalancer with BACKEND_URL including the backend port; backend ClusterIP with DB_* from ConfigMap + RDS secret', async () => {
  const c = W.classify(await W.localSource(THREE)), { frontend, backend } = by(c);
  const back = generateEksManifests({ projectId: 60, component: backend, outputs: outputs(60, 'backend'), database: dbOut, tag: SHA, servicePort: backend.port }).yaml;
  const front = generateEksManifests({ projectId: 60, component: frontend, outputs: outputs(60, 'frontend'), tag: SHA, backendHost: 'p60-backend', backendPort: backend.port }).yaml;
  assert.match(front, /type: LoadBalancer/); assert.doesNotMatch(back, /LoadBalancer/); assert.match(back, /type: ClusterIP/);
  assert.match(front, /BACKEND_URL: "http:\/\/p60-backend\.cloudsentinel-p-60\.svc\.cluster\.local:3000"/);
  assert.match(front, /BACKEND_HOST: "p60-backend\.cloudsentinel-p-60\.svc\.cluster\.local"/); assert.match(front, /BACKEND_PORT: "3000"/);
  assert.doesNotMatch(front, /ExternalSecret/); // the static frontend has no keys and no database
  assert.match(back, /port: 3000\n\s+targetPort: 3000/); // the URL above reaches the backend Service as written
  assert.match(front, /port: 80\n\s+targetPort: 8080/);
  for (const y of [front, back]) assert.match(y, /readinessProbe:\n\s+httpGet:\n\s+path: \/health\n/);
  assert.match(back, /DB_HOST: "cloudsentinel-p60-db\.abcdefghij12\.ap-south-1\.rds\.amazonaws\.com"/); assert.match(back, /DB_PORT: "5432"/); assert.match(back, /DB_NAME: "app"/);
  assert.match(back, /property: username/); assert.match(back, /property: password/); assert.match(back, /name: p60-backend-db/);
  assert.match(back, /secretRef:\n\s+name: p60-backend-db/); assert.match(back, /configMapRef:\n\s+name: p60-backend-config/);
  assert.match(front, /mountPath: \/etc\/nginx\/conf\.d/); assert.match(front, /readOnlyRootFilesystem: true/);
  assert.throws(() => generateEksManifests({ projectId: 60, component: frontend, outputs: outputs(60, 'frontend'), tag: SHA, backendHost: 'p60-backend', backendPort: 80 }), /backend port/);
});

test('EKS: an analysis made before this change (no backendPort) keeps the old URL without a port and the old Service port', async () => {
  const c = W.classify(await W.localSource(path.join(FIX, 'cloudsentinel-test-three-tier')));
  const { frontend } = by(c); delete frontend.backendPort; delete frontend.healthPath;
  const front = generateEksManifests({ projectId: 43, component: frontend, outputs: outputs(43, 'frontend'), tag: 'v1', backendHost: 'p43-backend' }).yaml;
  assert.match(front, /BACKEND_URL: "http:\/\/p43-backend\.cloudsentinel-p-43\.svc\.cluster\.local"/); assert.doesNotMatch(front, /BACKEND_PORT/);
});

// ---- Promote ---------------------------------------------------------------------------------------------------
const REPO = c => `${REG}/cloudsentinel/p-9201-${c}`;
const STAGES = ['SAST', 'Dependency', 'IaC', 'Deploy', 'DAST'];
const cfg = () => P.targetConfig({ PROMOTE_KUBE_CONTEXT: 'eks-cloudsentinel', PROMOTE_REGISTRY: REG, PROMOTE_AWS_ACCOUNT: ACCOUNT, PROMOTE_AWS_REGION: 'ap-south-1' });
const threeApplied = () => ({ status: 'APPLIED', classification: { result: 'CONTAINER', components: [{ name: 'frontend', port: 8080, healthPath: '/health' }, { name: 'backend', port: 3000, healthPath: '/health' }] },
  outputs: { components: { frontend: { repository_url: REPO('frontend') }, backend: { repository_url: REPO('backend') } } } });

function promoteWorld(o = {}) {
  const calls = [], audit = [];
  const record = o.record || threeApplied();
  const engine = { async get() { return record; }, gate() { return { enabled: true, reasons: [] }; },
    async artifacts(p, { tag }) { calls.push(['artifacts', tag]); return record.classification.components.map(c => ({ component: c.name, manifests: { namespace: 'cloudsentinel-p-9201', name: `p9201-${c.name}`, yaml: `image: ${REPO(c.name)}:${tag}\n#${c.name}\n` } })); } };
  const deployed = { ...(o.deployed || {}) };
  const kube = {
    async reachable() { return true; },
    async deployedImage(ns, name) { return deployed[name] || null; },
    async apply(yaml, { dryRun }) { calls.push([dryRun ? 'dry-run' : 'apply', /#(\w+)/.exec(yaml)[1]]); if (!dryRun) { const n = /#(\w+)/.exec(yaml)[1]; deployed[`p9201-${n}`] = /image: (\S+)/.exec(yaml)[1]; } },
    async rollout(ns, name) { calls.push(['rollout', name]); return o.rolloutFails === name ? { ok: false, detail: 'progress deadline exceeded' } : { ok: true, detail: 'ok' }; },
    async undo(ns, name) { calls.push(['undo', name]); return { ok: true, detail: 'rolled back' }; },
    async health(ns, name, port, hp) { calls.push(['health', name, port, hp]); return o.unhealthy === name ? { ok: false, detail: 'HTTP 500' } : { ok: true, detail: `GET ${hp} -> 200 via port-forward` }; },
  };
  const registry = { async describe(repo) { calls.push(['describe', repo.split('/').pop()]); return o.existing?.[repo.split('-').pop()] || { exists: false }; },
    async push(id, ref) { calls.push(['push', id, ref]); } };
  const ctx = { project: { id: 9201 }, executionId: 8, settings: { target: 'eks', approval: 'manual' }, stagesCompleted: STAGES,
    image: { localImageId: hex('f'), sourceCommit: SHA, ...(o.noImages ? {} : { components: o.images || { frontend: hex('f'), backend: hex('b') } }) } };
  return { calls, audit, run: () => P.promote(ctx, { engine, kube, registry, config: cfg(), required: STAGES, audit: async e => { audit.push(e); } }) };
}

test('Promote: a scanned image per component is pushed to its own ECR repo, backend applied first, health per component on its path', async () => {
  const w = promoteWorld(), r = await w.run();
  assert.equal(r.status, 'PROMOTED'); assert.deepEqual(r.components.map(c => c.name), ['backend', 'frontend']);
  assert.deepEqual(w.calls.filter(c => c[0] === 'push'), [['push', hex('b'), `${REPO('backend')}:${SHA}`], ['push', hex('f'), `${REPO('frontend')}:${SHA}`]]);
  assert.deepEqual(w.calls.map(c => c.join(':')).filter(c => /^(dry-run|apply|rollout|health)/.test(c)).slice(0, 4), ['dry-run:backend', 'dry-run:frontend', 'apply:backend', 'apply:frontend']);
  assert.deepEqual(w.calls.filter(c => c[0] === 'health'), [['health', 'p9201-backend', 3000, '/health'], ['health', 'p9201-frontend', 8080, '/health']]);
  assert.deepEqual(w.calls.filter(c => c[0] === 'rollout').map(c => c[1]), ['p9201-backend', 'p9201-frontend']);
  assert.ok(!JSON.stringify(r).includes(':latest'));
  assert.equal(w.audit.filter(a => a.action === 'promote-rollout').length, 2);
});

test('Promote: no longer stops for multi-component projects; it still stops when a component has no scanned image', async () => {
  assert.equal((await promoteWorld().run()).status, 'PROMOTED');
  for (const o of [{ noImages: true }, { images: { frontend: hex('f') } }, { images: { frontend: hex('f'), backend: 'latest' } }]) {
    const w = promoteWorld(o), r = await w.run();
    assert.equal(r.status, 'NEEDS_REVIEW', JSON.stringify(o)); assert.match(r.reason, /one scanned image per component/);
    assert.deepEqual(w.calls, []); // nothing pushed or applied
  }
});

test('Promote: a component without the health endpoint falls back to the platform path; single-image path unchanged', async () => {
  const rec = threeApplied(); delete rec.classification.components[1].healthPath;
  const w = promoteWorld({ record: rec }); await w.run();
  assert.deepEqual(w.calls.filter(c => c[0] === 'health').map(c => c[3]), ['/', '/health']);
});

test('Promote: a failed rollout or health check rolls every applied component back', async () => {
  for (const o of [{ rolloutFails: 'p9201-frontend' }, { unhealthy: 'p9201-backend' }]) {
    const w = promoteWorld({ ...o, deployed: { 'p9201-frontend': `${REPO('frontend')}:old`, 'p9201-backend': `${REPO('backend')}:old` } }), r = await w.run();
    assert.equal(r.status, 'FAILED'); assert.match(r.reason, /rollback done/);
    assert.deepEqual(w.calls.filter(c => c[0] === 'undo').map(c => c[1]).sort(), ['p9201-backend', 'p9201-frontend']);
  }
});

test('Promote: every component already deployed and healthy is ALREADY_PROMOTED; a different image under the tag is refused', async () => {
  const ok = promoteWorld({ existing: { frontend: { exists: true, configDigest: 'sha256:' + '1'.repeat(64) }, backend: { exists: true, configDigest: 'sha256:' + '2'.repeat(64) } }, deployed: { 'p9201-frontend': `${REPO('frontend')}:${SHA}`, 'p9201-backend': `${REPO('backend')}:${SHA}` } });
  const r = await ok.run(); assert.equal(r.status, 'ALREADY_PROMOTED'); assert.equal(ok.calls.filter(c => c[0] === 'apply').length, 0);
  const bad = promoteWorld({ existing: { backend: { exists: true, configDigest: 'sha256:' + '2'.repeat(64) } } });
  const b = await bad.run(); assert.equal(b.status, 'FAILED'); assert.match(b.reason, /refusing to overwrite/); assert.equal(bad.calls.filter(c => c[0] === 'apply').length, 0);
});

test('runForPipeline hands the per-component image IDs of the Deploy stage to Promote and records the result', async () => {
  const queries = [], calls = [];
  const pool = { query: async (sql, params) => {
    queries.push([sql, params]);
    if (/promote_target, promote_approval FROM projects/.test(sql)) return { rows: [{ promote_target: 'eks', promote_approval: 'manual' }] };
    if (/SELECT id, user_id/.test(sql)) return { rows: [{ id: 9201, user_id: 4, repo_url: 'https://github.com/o/r', github_token: null }] };
    return { rows: [] };
  } };
  const record = threeApplied();
  const engine = { async get() { return record; }, gate() { return { enabled: true, reasons: [] }; }, async recordAudit() {},
    async artifacts(p, { tag }) { return record.classification.components.map(c => ({ component: c.name, manifests: { namespace: 'cloudsentinel-p-9201', name: `p9201-${c.name}`, yaml: `#${c.name}\n` } })); } };
  const kube = { async reachable() { return true; }, async deployedImage() { return null; }, async apply() {}, async rollout() { return { ok: true, detail: 'ok' }; }, async undo() { return { ok: true, detail: '' }; }, async health() { return { ok: true, detail: 'ok' }; } };
  const registry = { async describe() { return { exists: false }; }, async push(id, ref) { calls.push([id, ref]); } };
  const r = await P.runForPipeline({ pool, projectId: 9201, executionId: 8, userId: 4, stagesCompleted: STAGES,
    deployResult: { localImageId: hex('f'), sourceCommit: SHA, imageIds: { frontend: hex('f'), backend: hex('b') } },
    deps: { engine, kube, registry, config: cfg(), autoDeploy: false, audit: async () => {} } });
  assert.equal(r.status, 'PROMOTED');
  assert.deepEqual(calls.map(c => c[0]).sort(), [hex('b'), hex('f')]);
  assert.equal(JSON.parse(queries.find(q => /SET promote_result/.test(q[0]))[1][0]).status, 'PROMOTED');
  // without per-component IDs (a single-image Deploy result) a two-component project still needs review
  const r2 = await P.runForPipeline({ pool, projectId: 9201, executionId: 9, userId: 4, stagesCompleted: STAGES, deployResult: { localImageId: hex('f'), sourceCommit: SHA },
    deps: { engine, kube, registry, config: cfg(), autoDeploy: false, audit: async () => {} } });
  assert.equal(r2.status, 'NEEDS_REVIEW');
});

// ---- writable paths on a read-only root filesystem ------------------------------------------------------------
// nginx-unprivileged writes its pid file and client/proxy temp files under /tmp, and renders its templates into
// /etc/nginx/conf.d: both must be writable emptyDir volumes (the root filesystem stays read-only).
const mounts = yaml => [...yaml.matchAll(/- name: (\S+)\n\s+mountPath: (\S+)/g)].map(m => [m[1], m[2]]);
const emptyDirs = yaml => [...yaml.matchAll(/- name: (\S+)\n\s+emptyDir: \{\}/g)].map(m => m[1]);

test('frontend: /tmp and /etc/nginx/conf.d are both writable emptyDirs on a read-only root (Minikube and EKS); backend gets /tmp only', async () => {
  const { classification } = await multi.detect(THREE);
  const { frontend, backend } = by(classification);
  const mini = multi.specsFor(classification, { projectId: 4, namespace: 'cloudsentinel-p-4', imageOf: c => `cloudsentinel-p4-${c.name}:t1`, generateK8sManifests });
  const eks = {
    frontend: generateEksManifests({ projectId: 60, component: frontend, outputs: outputs(60, 'frontend'), tag: SHA, backendHost: 'p60-backend', backendPort: backend.port }).yaml,
    backend: generateEksManifests({ projectId: 60, component: backend, outputs: outputs(60, 'backend'), database: dbOut, tag: SHA, servicePort: backend.port }).yaml,
  };
  const views = { 'Minikube frontend': mini.find(s => s.c.name === 'frontend').deployment, 'EKS frontend': eks.frontend };
  for (const [what, y] of Object.entries(views)) {
    assert.match(y, /readOnlyRootFilesystem: true/, what);
    const m = Object.fromEntries(mounts(y).map(([n, p]) => [p, n]));
    assert.ok(m['/tmp'], `${what}: /tmp mounted`); assert.ok(m['/etc/nginx/conf.d'], `${what}: /etc/nginx/conf.d mounted`);
    for (const p of ['/tmp', '/etc/nginx/conf.d']) assert.ok(emptyDirs(y).includes(m[p]), `${what}: ${p} is an emptyDir`);
    const names = mounts(y).map(x => x[0]); assert.equal(new Set(names).size, names.length, `${what}: volume names are unique`);
  }
  for (const [what, y] of [['Minikube backend', mini.find(s => s.c.name === 'backend').deployment], ['EKS backend', eks.backend]]) {
    const m = Object.fromEntries(mounts(y).map(([n, p]) => [p, n]));
    assert.ok(m['/tmp'] && emptyDirs(y).includes(m['/tmp']), `${what}: /tmp writable (Node needs nothing more)`);
    assert.equal(m['/etc/nginx/conf.d'], undefined, `${what}: no nginx mounts`);
  }
});
