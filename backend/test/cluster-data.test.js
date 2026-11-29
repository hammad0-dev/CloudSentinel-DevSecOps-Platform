'use strict';
// Live cluster data for the Kubernetes, Secrets and Monitoring pages (services/clusterData.js, routes/projectCluster.js):
// EKS for projects deployed there, Minikube otherwise; owner only (another user's project answers 404); read only;
// Secret values never read. Mocked kubectl reader and database; no cluster is contacted.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const data = require('../services/clusterData');
const { TEMPLATE, MASK } = require('../services/secretsInventory');

const ENV = { PROMOTE_KUBE_CONTEXT: 'eks-cloudsentinel' };
const NS = 'cloudsentinel-p-29';
const PROJECTS = [{ id: 29, user_id: 3, promote_target: 'eks' }, { id: 30, user_id: 4, promote_target: 'eks' }, { id: 31, user_id: 3, promote_target: 'none' }, { id: 32, user_id: 3, promote_target: 'eks' }];
function db({ deployments = { 29: 'ACTIVE', 30: 'ACTIVE', 32: 'DESTROYED' }, promoted = {}, alerts = [] } = {}) {
  const queries = [];
  return { queries, async query(sql, params) {
    queries.push({ sql, params });
    if (/FROM projects WHERE id=\$1 AND user_id=\$2/.test(sql)) return { rows: PROJECTS.filter(p => p.id === params[0] && p.user_id === params[1]) };
    if (/FROM auto_deployments/.test(sql)) return { rows: deployments[params[0]] ? [{ status: deployments[params[0]] }] : [] };
    if (/FROM pipeline_executions/.test(sql)) return { rows: promoted[params[0]] ? [{ promote_result: { status: promoted[params[0]] } }] : [] };
    if (/FROM secret_policies/.test(sql)) return { rows: [{ namespace: NS, secret_name: 'p29-app-secrets', rotation_days: 30, expires_at: null }] };
    if (/FROM security_alerts/.test(sql)) return { rows: alerts.filter(a => a.project_id === params[0]) };
    throw new Error(`unexpected query: ${sql}`);
  } };
}
const OWNED_NS = { metadata: { name: NS, labels: { owner: 'project-29', 'managed-by': 'cloudsentinel' } } };
const pod = (name, ns = NS, extra = {}) => ({ metadata: { name, namespace: ns, labels: { app: 'p29-app' } }, spec: { nodeName: 'ip-10-40-1-5', containers: [{ name: 'app', image: 'repo/p-29-app:abc', securityContext: { runAsNonRoot: true }, resources: { limits: { cpu: '500m', memory: '512Mi' } } }] }, status: { phase: 'Running', conditions: [{ type: 'Ready', status: 'True' }], containerStatuses: [{ restartCount: 1 }] }, ...extra });
const SECRET_LINES = [`p29-app-secrets\tOpaque\t2026-11-01T00:00:00Z\t..\tExternalSecret,\tmanaged-by=cloudsentinel;\t2026-11-20T00:00:00Z,`, `p29-app-db\tOpaque\t2026-11-28T00:00:00Z\t..\t\t\t`].join('\n') + '\n';
function reader({ namespace = OWNED_NS, failNamespace = null, kyverno = true } = {}) {
  const calls = [];
  const items = {
    deployments: { items: [{ metadata: { name: 'p29-app', namespace: NS }, spec: { replicas: 2 }, status: { readyReplicas: 2, availableReplicas: 2, conditions: [{ type: 'Available', status: 'True', reason: 'MinimumReplicasAvailable' }] } }] },
    pods: { items: [pod('p29-app-1'), pod('p29-app-2'), pod('intruder', 'cloudsentinel-p-30')] },
    services: { items: [{ metadata: { name: 'p29-app', namespace: NS }, spec: { type: 'LoadBalancer', ports: [{ port: 80 }] }, status: { loadBalancer: { ingress: [{ hostname: 'k8s-x.elb.ap-south-1.amazonaws.com' }] } } }] },
    'validatingpolicies.policies.kyverno.io': { items: [{ metadata: { name: 'require-run-as-non-root' }, spec: { validationActions: ['Deny'] }, status: { conditionStatus: { ready: true } } }] },
    policyreports: { items: [{ kind: 'PolicyReport', scope: { kind: 'Pod', name: 'p29-app-1', namespace: NS }, results: [{ policy: 'require-run-as-non-root', rule: 'check', result: 'pass' }, { policy: 'require-requests-limits', rule: 'limits', result: 'fail', message: 'limits required' }] }] },
    'externalsecrets.external-secrets.io': { items: [{ metadata: { name: 'p29-app-secrets' }, spec: { refreshInterval: '1m', target: { name: 'p29-app-secrets' } }, status: { refreshTime: '2026-11-29T00:00:00Z', conditions: [{ type: 'Ready', status: 'True', reason: 'SecretSynced' }] } }] },
    events: null, nodes: { items: [{ metadata: { name: 'ip-10-40-1-5' }, status: { allocatable: { cpu: '2', memory: '8Gi' } } }] },
  };
  return { calls,
    async json(args) {
      calls.push(['json', ...args]);
      const [, kind] = args;
      if (kind === 'namespace') { if (failNamespace) throw Object.assign(new Error(failNamespace), { stderr: failNamespace }); return namespace; }
      if (kind === 'validatingpolicies.policies.kyverno.io' && !kyverno) throw new Error(`error: the server doesn't have a resource type "validatingpolicies"`);
      if (kind === 'clusterpolicies' && !kyverno) throw new Error(`error: the server doesn't have a resource type "clusterpolicies"`);
      if (kind === 'events') return args.includes('default')
        ? { items: [{ type: 'Warning', reason: 'NodeNotReady', involvedObject: { kind: 'Node', name: 'ip-10-40-1-5' }, lastTimestamp: '2026-11-29T01:00:00Z', message: 'Node is not ready' }] }
        : { items: [{ metadata: { namespace: NS }, type: 'Warning', reason: 'BackOff', involvedObject: { kind: 'Pod', name: 'p29-app-1' }, lastTimestamp: '2026-11-29T02:00:00Z', count: 3, message: 'Back-off restarting failed container' }, { metadata: { namespace: 'cloudsentinel-p-30' }, reason: 'Leak', involvedObject: { kind: 'Pod', name: 'other' } }] };
      return items[kind];
    },
    async text(args) { calls.push(['text', ...args]); return SECRET_LINES; },
    async raw(p) {
      calls.push(['raw', p]);
      if (p.endsWith('/nodes')) return { items: [{ metadata: { name: 'ip-10-40-1-5' }, usage: { cpu: '500m', memory: '2Gi' } }] };
      if (p.includes('/pods')) return { items: [{ metadata: { name: 'p29-app-1', namespace: NS }, containers: [{ usage: { cpu: '20m', memory: '64Mi' } }] }] };
      if (p.includes('/proxy/api/v1/alerts')) return { data: { alerts: [
        { labels: { alertname: 'KubePodCrashLooping', severity: 'warning', namespace: NS, pod: 'p29-app-1' }, state: 'firing', activeAt: '2026-11-29T02:00:00Z', annotations: { summary: 'Pod is crash looping' } },
        { labels: { alertname: 'KubePodCrashLooping', namespace: 'cloudsentinel-p-30', pod: 'secret-other' }, state: 'firing' },
        { labels: { alertname: 'NodeHighCPU', severity: 'critical' }, state: 'firing', annotations: { summary: 'node details' } },
      ] } };
      throw new Error('unexpected raw path');
    },
  };
}
const user = { id: 3, email: 'owner@example.org' };

test('where: EKS for a project with an ACTIVE automatic deployment or a successful Promote, Minikube otherwise', async () => {
  assert.equal((await data.target(db(), 3, '29', ENV)).kind, 'eks');
  assert.equal((await data.target(db(), 3, '29', ENV)).context, 'eks-cloudsentinel');
  assert.equal((await data.target(db(), 3, '31', ENV)).kind, 'minikube', 'promote_target none');
  assert.equal((await data.target(db(), 3, '32', ENV)).kind, 'minikube', 'deployment destroyed');
  assert.equal((await data.target(db({ promoted: { 32: 'PROMOTED' } }), 3, '32', ENV)).kind, 'eks', 'manual Promote');
  assert.equal((await data.target(db(), 3, '29', {})).kind, 'minikube', 'no EKS context configured');
  assert.equal((await data.target(db(), 3, '29', { KUBERNETES_MINIKUBE_CONTEXT: 'mk' })).context, 'mk');
});

test('owner only: another user\'s project and an unknown project answer 404; an invalid id 400; nothing read', async () => {
  for (const fn of [data.kubernetesData, data.secretsData, data.monitoringData]) {
    const r = reader();
    assert.deepEqual(await fn(db(), user, '30', { env: ENV, reader: r }), { code: 404, body: { error: 'Project not found' } });
    assert.deepEqual(await fn(db(), user, '999', { env: ENV, reader: r }), { code: 404, body: { error: 'Project not found' } });
    assert.equal((await fn(db(), user, '29abc', { env: ENV, reader: r })).code, 400);
    assert.equal(r.calls.length, 0, 'the cluster is not touched for a refused request');
  }
});

test('Kubernetes page on EKS: deployments, pods, services and status of the project namespace only, plus Kyverno results', async () => {
  const r = reader();
  const { code, body } = await data.kubernetesData(db(), user, '29', { env: ENV, reader: r });
  assert.equal(code, 200);
  assert.deepEqual([body.cluster, body.clusterType, body.context, body.namespace, body.status], ['eks', 'AWS EKS', 'eks-cloudsentinel', NS, 'observed']);
  assert.deepEqual(body.counts, { deployments: 1, pods: 2, running: 2, ready: 2, desiredReplicas: 2, readyReplicas: 2 });
  assert.deepEqual(body.pods.map(p => p.name), ['p29-app-1', 'p29-app-2'], 'a pod of another namespace in the answer is dropped');
  assert.equal(body.services[0].loadBalancer, 'assigned');
  assert.equal(body.policies.status, 'observed');
  assert.deepEqual(body.policies.policies, [{ name: 'require-run-as-non-root', action: 'Deny', ready: true }]);
  assert.equal(body.policies.compliance.score, 50);
  assert.ok(r.calls.every(c => c[0] !== 'json' || c[1] === 'get'));
  assert.ok(r.calls.filter(c => ['deployments', 'pods', 'services', 'policyreports'].includes(c[2])).every(c => c.includes('-n') && c.includes(NS)));
});

test('EKS namespace checks: missing -> not_deployed; wrong owner label -> not_connected; Kyverno missing is stated', async () => {
  assert.equal((await data.kubernetesData(db(), user, '29', { env: ENV, reader: reader({ failNamespace: 'Error from server (NotFound): namespaces "cloudsentinel-p-29" not found' }) })).body.status, 'not_deployed');
  const foreign = await data.kubernetesData(db(), user, '29', { env: ENV, reader: reader({ namespace: { metadata: { name: NS, labels: { owner: 'project-30', 'managed-by': 'cloudsentinel' } } } }) });
  assert.deepEqual([foreign.body.status, foreign.body.reason], ['not_connected', 'namespace ownership could not be verified']);
  assert.equal((await data.kubernetesData(db(), user, '29', { env: ENV, reader: reader({ failNamespace: 'Unable to connect to the server' }) })).body.status, 'not_connected');
  assert.equal((await data.kubernetesData(db(), user, '29', { env: ENV, reader: reader({ kyverno: false }) })).body.policies.status, 'kyverno_not_installed');
});

test('Secrets page on EKS: metadata only (names, age, rotation/sync status); values are never requested or returned', async () => {
  const r = reader();
  const { body } = await data.secretsData(db(), user, '29', { env: ENV, reader: r, now: new Date('2026-11-29T12:00:00Z') });
  assert.equal(body.cluster, 'eks');
  const get = r.calls.find(c => c[0] === 'text');
  assert.deepEqual(get.slice(1), ['get', 'secrets', '-n', NS, '-o', `go-template=${TEMPLATE}`], 'metadata-only template; never -o json/yaml');
  assert.ok(!r.calls.some(c => c.includes('secret') && (c.includes('json') || c.includes('yaml'))));
  const app = body.secrets.find(s => s.name === 'p29-app-secrets');
  assert.deepEqual([app.value, app.keysCount, app.source, app.ageDays], [MASK, 2, 'External Secrets Operator', 28]);
  assert.deepEqual(app.externalSecret, { refreshInterval: '1m', lastSyncedAt: '2026-11-29T00:00:00Z', synced: true, reason: 'SecretSynced' });
  assert.equal(app.rotation.status, 'WITHIN_POLICY');
  assert.equal(body.secrets.find(s => s.name === 'p29-app-db').rotation.status, 'NO_POLICY');
  for (const s of body.secrets) assert.deepEqual(Object.keys(s).filter(k => /data|stringData|secretValue/i.test(k)), []);
});

test('Monitoring page on EKS: app and cluster events, metrics, project alerts (other projects\' alerts excluded)', async () => {
  const pool = db({ alerts: [{ project_id: 29, id: 1, rule: 'k8s_pod_restart_loop', severity: 'HIGH', status: 'OPEN', source: 'k8s' }, { project_id: 30, id: 2, rule: 'x' }] });
  const { body } = await data.monitoringData(pool, user, '29', { env: ENV, reader: reader() });
  assert.deepEqual(body.events.app.map(e => e.reason), ['BackOff'], 'events of another namespace dropped');
  assert.deepEqual(body.events.cluster.map(e => [e.reason, e.object]), [['NodeNotReady', 'Node/ip-10-40-1-5']]);
  assert.equal(body.metrics.status, 'observed');
  assert.deepEqual(body.metrics.pods.map(p => [p.name, p.cpuMillicores, p.memoryMiB]), [['p29-app-1', 20, 64]]);
  assert.equal(body.metrics.nodes[0].cpuPercent, 25);
  assert.deepEqual(body.alerts.prometheus.project.map(a => [a.name, a.pod, a.summary]), [['KubePodCrashLooping', 'p29-app-1', 'Pod is crash looping']]);
  assert.deepEqual(body.alerts.prometheus.cluster, [{ name: 'NodeHighCPU', severity: 'critical', state: 'firing' }], 'cluster alerts: names only');
  assert.ok(!JSON.stringify(body).includes('secret-other'));
  assert.deepEqual(body.alerts.cloudsentinel.map(a => a.id), [1]);
  assert.equal(body.logs.selector, `{namespace="${NS}"}`);
});

test('not on EKS: the existing Minikube readers answer (owner checked by them and here)', async () => {
  const seen = [];
  const minikube = {
    inventory: async (p, uid, id) => { seen.push(['inventory', uid, id]); return { code: 200, body: { status: 'observed', clusterType: 'Local Minikube' } }; },
    policies: async (p, uid, id) => { seen.push(['policies', uid, id]); return { code: 200, body: { status: 'observed' } }; },
    secrets: async (p, u, id) => { seen.push(['secrets', u.id, id]); return { code: 200, body: { status: 'observed', secrets: [] } }; },
    usage: async (p, uid, id) => { seen.push(['usage', uid, id]); return { code: 200, body: { status: 'metrics_unavailable' } }; },
    json: async () => ({ items: [{ metadata: { namespace: 'cloudsentinel-p-31' }, reason: 'Pulled', involvedObject: { kind: 'Pod', name: 'a' } }] }),
  };
  const r = reader();
  const k = await data.kubernetesData(db(), user, '31', { env: ENV, reader: r, minikube });
  assert.deepEqual([k.body.cluster, k.body.inventory.clusterType, k.body.policies.status], ['minikube', 'Local Minikube', 'observed']);
  assert.equal((await data.secretsData(db(), user, '31', { env: ENV, reader: r, minikube })).body.cluster, 'minikube');
  const m = await data.monitoringData(db(), user, '31', { env: ENV, reader: r, minikube });
  assert.deepEqual([m.body.cluster, m.body.metrics.status, m.body.events.app[0].reason], ['minikube', 'metrics_unavailable', 'Pulled']);
  assert.equal(r.calls.length, 0, 'the EKS reader is not used');
  assert.deepEqual(seen.map(s => s[0]), ['inventory', 'policies', 'secrets', 'usage']);
});

test('EKS reader: read only, explicit --context, only the metrics and Prometheus alert APIs through get --raw', async () => {
  const runs = [];
  const read = data.eksReader({ context: 'eks-cloudsentinel', run: async (bin, args) => { runs.push(args); return { code: 0, stdout: '{"items":[]}', stderr: '' }; } });
  await read.json(['get', 'pods', '-n', NS]);
  assert.deepEqual(runs[0].slice(0, 3), ['--context', 'eks-cloudsentinel', '--request-timeout=10s']);
  await assert.rejects(read.json(['delete', 'pods', '--all']), /read only/);
  await assert.rejects(read.text(['apply', '-f', 'x']), /read only/);
  for (const bad of ['/api/v1/namespaces/cloudsentinel-p-29/secrets', '/apis/metrics.k8s.io/v1beta1/namespaces/kube-system/pods', '/api/v1/namespaces/monitoring/services/x:9090/proxy/api/v1/admin/tsdb/delete_series']) await assert.rejects(read.raw(bad), /path not allowed/, bad);
  await read.raw(`/apis/metrics.k8s.io/v1beta1/namespaces/${NS}/pods`);
  assert.equal(runs.length, 2);
});

// ---- routes: the same rules through HTTP -------------------------------------------------------------------------
const SECRET = 'cluster-route-secret-0123456789';
test('routes: every new endpoint needs a session and answers 404 for another user\'s project', async t => {
  const pool = db();
  const dbPath = path.join(__dirname, '../db.js');
  const saved = require.cache[dbPath];
  require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: pool };
  const routerPath = require.resolve('../routes/projectCluster');
  delete require.cache[routerPath];
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const app = express(); app.use('/api/cluster', require('../routes/projectCluster'));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.close(); if (saved) require.cache[dbPath] = saved; else delete require.cache[dbPath]; delete require.cache[routerPath]; if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const base = `http://127.0.0.1:${s.address().port}/api/cluster/projects`;
  const call = async (url, uid) => { const r = await fetch(base + url, { headers: uid ? { authorization: `Bearer ${jwt.sign({ id: uid }, SECRET)}` } : {} }); return { status: r.status, body: await r.json().catch(() => null), cache: r.headers.get('cache-control') }; };
  for (const page of ['kubernetes', 'secrets', 'monitoring']) {
    assert.equal((await call(`/30/${page}`)).status, 401, `${page}: signed-in session required`);
    const other = await call(`/30/${page}`, 3);
    assert.deepEqual([other.status, other.body, other.cache], [404, { error: 'Project not found' }, 'no-store'], `${page}: another user's project`);
    assert.equal((await call(`/999/${page}`, 3)).status, 404);
    assert.equal((await call(`/0/${page}`, 3)).status, 400);
  }
  assert.ok(!pool.queries.some(q => /auto_deployments|pipeline_executions|secret_policies|security_alerts/.test(q.sql)), 'nothing about the project is read after the ownership check fails');
});
