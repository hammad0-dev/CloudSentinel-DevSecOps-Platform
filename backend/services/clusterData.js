'use strict';
// Live cluster data for the Kubernetes, Secrets and Monitoring pages (docs/auto-deploy.md, "Cluster data").
//
// A project deployed to EKS (promote_target=eks and an ACTIVE automatic deployment, or a successful Promote) is read
// from the EKS cluster (PROMOTE_KUBE_CONTEXT); every other project falls back to the existing Minikube readers.
// Every read:
//   - is for the signed-in OWNER only (another user's project, or an unknown one, answers 404);
//   - is read only (kubectl get), with the explicit --context, inside the project's own namespace
//     cloudsentinel-p-<id> (built from the numeric id), after checking the namespace's owner labels;
//   - never reads Secret values: Secrets are listed with the metadata-only go-template of secretsInventory.js, and
//     ExternalSecrets carry only sync status.
const os = require('node:os');
const { exec } = require('./promoteStage');
const { config } = require('./autoDeploy/config');
const { observations, projectInventory } = require('./kubernetesInventory');
const { summarizePolicyReports, complianceScore, projectPolicies } = require('./kubernetesPolicy');
const { nodeUsage, podUsage, projectUsage } = require('./kubernetesUsage');
const secretsInventory = require('./secretsInventory');
const { kubectlJson } = require('./kubectlJson');

const NS = /^cloudsentinel-p-[1-9][0-9]*$/;
const PROMOTED = new Set(['PROMOTED', 'ALREADY_PROMOTED']);
const clip = (s, n = 300) => String(s ?? '').slice(0, n);
const missing = e => /doesn't have a resource type|no matches for kind|could not find the requested resource|NotFound|not found/i.test(String(e?.message || e?.stderr || ''));

// ---- who and where ---------------------------------------------------------------------------------------------
// { code, body } for a refusal, otherwise { project, kind: 'eks' | 'minikube', context, namespace }.
async function target(pool, userId, id, env = process.env) {
  if (!/^[1-9]\d*$/.test(String(id)) || !Number.isSafeInteger(Number(id))) return { code: 400, body: { error: 'Valid project required' } };
  const projectId = Number(id);
  const { rows } = await pool.query('SELECT id, user_id, promote_target FROM projects WHERE id=$1 AND user_id=$2', [projectId, userId]);
  if (!rows.length) return { code: 404, body: { error: 'Project not found' } };
  const project = rows[0], namespace = `cloudsentinel-p-${projectId}`;
  const context = config(env).kubeContext;
  let onEks = false;
  if (project.promote_target === 'eks' && /^[A-Za-z0-9._@:-]{1,100}$/.test(context)) {
    const dep = await pool.query('SELECT status FROM auto_deployments WHERE project_id=$1 ORDER BY id DESC LIMIT 1', [projectId]).catch(() => ({ rows: [] }));
    const run = await pool.query("SELECT promote_result FROM pipeline_executions WHERE project_id=$1 AND promote_result IS NOT NULL ORDER BY id DESC LIMIT 1", [projectId]).catch(() => ({ rows: [] }));
    onEks = dep.rows[0]?.status === 'ACTIVE' || PROMOTED.has(run.rows[0]?.promote_result?.status);
  }
  return { project, kind: onEks ? 'eks' : 'minikube', context: onEks ? context : (env.KUBERNETES_MINIKUBE_CONTEXT || 'minikube'), namespace };
}

// Read-only kubectl on the EKS context. Only `get` (and `get --raw` of the metrics and Prometheus alert APIs).
function eksReader({ context, run = exec, kubectl = process.env.PROMOTE_KUBECTL_BIN || 'kubectl' }) {
  const env = { PATH: `${os.homedir()}/.local/bin:${process.env.PATH || '/usr/bin:/bin'}`, HOME: os.homedir(), ...(process.env.KUBECONFIG ? { KUBECONFIG: process.env.KUBECONFIG } : {}) };
  const k = async args => {
    if (args[0] !== 'get') throw new Error('read only');
    const r = await run(kubectl, ['--context', context, '--request-timeout=10s', ...args], { env, timeout: 20000 });
    if (r.code !== 0) throw Object.assign(new Error(clip(r.stderr || 'kubectl failed')), { stderr: r.stderr });
    return r.stdout;
  };
  const json = async args => JSON.parse(await k([...args, '-o', 'json']));
  return {
    json, text: k,
    raw: async p => {
      if (!/^\/(apis\/metrics\.k8s\.io\/v1beta1\/(nodes|namespaces\/cloudsentinel-p-[1-9][0-9]*\/pods)|api\/v1\/namespaces\/monitoring\/services\/[a-z0-9-]{1,63}:9090\/proxy\/api\/v1\/alerts)$/.test(p)) throw new Error('path not allowed');
      return JSON.parse(await k(['get', '--raw', p]));
    },
  };
}

// The namespace must exist and carry this project's owner labels (eksManifests.js).
async function ownedNamespace(read, t) {
  if (!NS.test(t.namespace)) return { status: 'not_connected', reason: 'invalid namespace' };
  let ns;
  try { ns = await read.json(['get', 'namespace', t.namespace]); }
  catch (e) { return missing(e) ? { status: 'not_deployed' } : { status: 'not_connected', reason: 'EKS cluster not reachable or not readable' }; }
  const l = ns?.metadata?.labels || {};
  if (ns?.metadata?.name !== t.namespace || l.owner !== `project-${t.project.id}` || l['managed-by'] !== 'cloudsentinel') return { status: 'not_connected', reason: 'namespace ownership could not be verified' };
  return null;
}

const base = t => ({ projectId: t.project.id, cluster: t.kind, clusterType: t.kind === 'eks' ? 'AWS EKS' : 'Local Minikube', context: t.context, namespace: t.namespace, observedAt: new Date().toISOString() });
const ready = p => (p.status?.conditions || []).some(c => c.type === 'Ready' && c.status === 'True');

// ---- Kubernetes page -------------------------------------------------------------------------------------------
async function eksKubernetes(t, read) {
  const out = base(t);
  const bad = await ownedNamespace(read, t);
  if (bad) return { ...out, ...bad };
  let deployments, pods, services;
  try { [deployments, pods, services] = await Promise.all(['deployments', 'pods', 'services'].map(x => read.json(['get', x, '-n', t.namespace]))); }
  catch { return { ...out, status: 'not_connected', reason: 'workloads could not be read' }; }
  const inNs = items => (items || []).filter(i => i.metadata?.namespace === t.namespace);
  const d = inNs(deployments.items), p = inNs(pods.items), s = inNs(services.items);
  let policies;
  try {
    const list = await read.json(['get', 'validatingpolicies.policies.kyverno.io']).catch(e => (missing(e) ? read.json(['get', 'clusterpolicies']) : Promise.reject(e)));
    const reports = await read.json(['get', 'policyreports', '-n', t.namespace]).catch(e => (missing(e) ? { items: [] } : Promise.reject(e)));
    const results = summarizePolicyReports(reports, t.namespace);
    policies = { status: 'observed', policies: (list.items || []).map(x => ({ name: x.metadata?.name, action: (x.spec?.validationActions || [x.spec?.validationFailureAction || 'Audit']).join(','), ready: (x.status?.conditions || []).some(c => c.type === 'Ready' && c.status === 'True') || x.status?.conditionStatus?.ready === true })), results, compliance: complianceScore(results) };
  } catch (e) { policies = { status: missing(e) ? 'kyverno_not_installed' : 'not_connected', reason: missing(e) ? 'Kyverno is not installed on the EKS cluster' : 'policy reports could not be read' }; }
  return { ...out, status: d.length ? 'observed' : 'not_deployed',
    counts: { deployments: d.length, pods: p.length, running: p.filter(x => x.status?.phase === 'Running').length, ready: p.filter(ready).length, desiredReplicas: d.reduce((n, x) => n + (x.spec?.replicas ?? 1), 0), readyReplicas: d.reduce((n, x) => n + (x.status?.readyReplicas || 0), 0) },
    deployments: d.map(x => ({ name: x.metadata.name, namespace: t.namespace, desired: x.spec?.replicas ?? 1, ready: x.status?.readyReplicas || 0, available: x.status?.availableReplicas || 0,
      conditions: (x.status?.conditions || []).map(c => ({ type: c.type, status: c.status, reason: c.reason || null })) })),
    pods: p.map(x => ({ name: x.metadata.name, namespace: t.namespace, phase: x.status?.phase || 'Unknown', ready: ready(x), node: x.spec?.nodeName || null,
      restarts: (x.status?.containerStatuses || []).reduce((n, c) => n + (c.restartCount || 0), 0), images: (x.spec?.containers || []).map(c => c.image) })),
    services: s.map(x => ({ name: x.metadata.name, type: x.spec?.type, ports: (x.spec?.ports || []).map(pt => pt.port), loadBalancer: (x.status?.loadBalancer?.ingress || [])[0]?.hostname ? 'assigned' : x.spec?.type === 'LoadBalancer' ? 'pending' : null })),
    issues: observations(p), policies };
}

// ---- Secrets page (metadata only) ------------------------------------------------------------------------------
async function eksSecrets(t, read, pool, now = new Date()) {
  const out = base(t);
  const bad = await ownedNamespace(read, t);
  if (bad) return { ...out, ...bad, secrets: [] };
  let secrets;
  try { secrets = secretsInventory.parseLines(await read.text(['get', 'secrets', '-n', t.namespace, '-o', `go-template=${secretsInventory.TEMPLATE}`]), t.namespace); }
  catch { return { ...out, status: 'not_connected', reason: 'Secret metadata could not be read', secrets: [] }; }
  // ExternalSecret sync status = rotation from AWS Secrets Manager (refreshInterval, last refresh, Ready).
  const synced = new Map();
  try {
    for (const es of (await read.json(['get', 'externalsecrets.external-secrets.io', '-n', t.namespace])).items || []) {
      const name = es.spec?.target?.name || es.metadata?.name;
      const cond = (es.status?.conditions || []).find(c => c.type === 'Ready') || {};
      synced.set(name, { refreshInterval: clip(es.spec?.refreshInterval, 20) || null, lastSyncedAt: es.status?.refreshTime || null, synced: cond.status === 'True', reason: clip(cond.reason, 80) || null });
    }
  } catch { /* ESO not installed: no sync status */ }
  let policies = new Map();
  try { policies = new Map((await pool.query('SELECT namespace, secret_name, rotation_days, expires_at FROM secret_policies WHERE project_id=$1', [t.project.id])).rows.map(r => [`${r.namespace}/${r.secret_name}`, r])); } catch { /* table missing */ }
  const DAY = 86400e3;
  return { ...out, status: 'observed', secrets: secrets.map(s => {
    const p = policies.get(`${s.namespace}/${s.name}`), sync = synced.get(s.name) || null;
    const lastChanged = [s.lastChangedAt, sync?.lastSyncedAt].filter(Boolean).sort().at(-1) || null;
    return { namespace: s.namespace, name: s.name, type: s.type, source: s.source, keysCount: s.keysCount, value: secretsInventory.MASK,
      createdAt: s.createdAt, ageDays: s.createdAt ? Math.floor((now - Date.parse(s.createdAt)) / DAY) : null, lastChangedAt: lastChanged,
      externalSecret: sync, rotation: secretsInventory.rotationStatus(p?.rotation_days, lastChanged, now), expiry: secretsInventory.expiryStatus(p?.expires_at ? String(p.expires_at instanceof Date ? p.expires_at.toISOString() : p.expires_at).slice(0, 10) : null, now) };
  }) };
}

// ---- Monitoring page -------------------------------------------------------------------------------------------
const eventRow = e => ({ time: e.lastTimestamp || e.eventTime || e.metadata?.creationTimestamp || null, type: e.type, reason: clip(e.reason, 80), object: `${e.involvedObject?.kind || '?'}/${clip(e.involvedObject?.name, 120)}`, count: e.count || 1, message: clip(e.message, 300) });
const newest = (rows, n) => rows.sort((a, b) => String(b.time).localeCompare(String(a.time))).slice(0, n);

async function projectAlerts(pool, projectId) {
  try { return (await pool.query("SELECT id, rule, severity, status, source, created_at FROM security_alerts WHERE project_id=$1 ORDER BY created_at DESC LIMIT 50", [projectId])).rows; }
  catch { return []; }
}

async function eksMonitoring(t, read, pool, env = process.env) {
  const out = base(t);
  const bad = await ownedNamespace(read, t);
  if (bad) return { ...out, ...bad };
  const settled = async p => p.then(v => ({ ok: true, v }), e => ({ ok: false, e }));
  const [appEvents, nodeEvents, nodes, nodeMetrics, podMetrics, prom] = await Promise.all([
    settled(read.json(['get', 'events', '-n', t.namespace])),
    settled(read.json(['get', 'events', '-n', 'default', '--field-selector', 'involvedObject.kind=Node'])),
    settled(read.json(['get', 'nodes'])),
    settled(read.raw('/apis/metrics.k8s.io/v1beta1/nodes')),
    settled(read.raw(`/apis/metrics.k8s.io/v1beta1/namespaces/${t.namespace}/pods`)),
    settled(read.raw(`/api/v1/namespaces/monitoring/services/${/^[a-z0-9-]{1,63}$/.test(env.EKS_PROMETHEUS_SERVICE || '') ? env.EKS_PROMETHEUS_SERVICE : 'kps-kube-prometheus-stack-prometheus'}:9090/proxy/api/v1/alerts`)),
  ]);
  const metrics = nodeMetrics.ok && nodes.ok
    ? { status: 'observed', nodes: nodeUsage(nodeMetrics.v, nodes.v), pods: podMetrics.ok ? podUsage(podMetrics.v, t.namespace) : [] }
    : { status: 'metrics_unavailable', reason: 'metrics-server is not reachable on the EKS cluster' };
  // Prometheus alerts: the project's own (namespace label) and cluster-level ones (no namespace label; names only).
  const firing = prom.ok ? (prom.v?.data?.alerts || []) : null;
  const alerts = {
    prometheus: firing === null ? { status: 'not_connected', reason: 'Prometheus (kube-prometheus-stack) could not be read' } : {
      status: 'observed',
      project: firing.filter(a => a.labels?.namespace === t.namespace).map(a => ({ name: clip(a.labels?.alertname, 100), severity: clip(a.labels?.severity, 20) || null, state: a.state, since: a.activeAt || null, pod: clip(a.labels?.pod, 120) || null, summary: clip(a.annotations?.summary, 300) || null })),
      cluster: firing.filter(a => !a.labels?.namespace).map(a => ({ name: clip(a.labels?.alertname, 100), severity: clip(a.labels?.severity, 20) || null, state: a.state })),
    },
    cloudsentinel: await projectAlerts(pool, t.project.id),
  };
  return { ...out, status: 'observed',
    events: { app: appEvents.ok ? newest((appEvents.v.items || []).filter(e => e.metadata?.namespace === t.namespace).map(eventRow), 50) : [], cluster: nodeEvents.ok ? newest((nodeEvents.v.items || []).map(eventRow), 30) : [], status: appEvents.ok ? 'observed' : 'not_connected' },
    metrics, alerts, logs: { source: 'Loki', selector: `{namespace="${t.namespace}"}` } };
}

// ---- route helpers: { code, body } -----------------------------------------------------------------------------
const readerFor = (t, opts) => opts.reader || eksReader({ context: t.context, run: opts.run });

async function kubernetesData(pool, user, id, opts = {}) {
  const t = await target(pool, user.id, id, opts.env);
  if (t.code) return t;
  if (t.kind === 'eks') return { code: 200, body: await eksKubernetes(t, readerFor(t, opts)) };
  const [inv, pol] = await Promise.all([(opts.minikube?.inventory || projectInventory)(pool, user.id, id), (opts.minikube?.policies || projectPolicies)(pool, user.id, id)]);
  return { code: 200, body: { ...base(t), status: inv.body?.status, inventory: inv.body, policies: pol.body } };
}

async function secretsData(pool, user, id, opts = {}) {
  const t = await target(pool, user.id, id, opts.env);
  if (t.code) return t;
  if (t.kind === 'eks') return { code: 200, body: await eksSecrets(t, readerFor(t, opts), pool, opts.now || new Date()) };
  const r = await (opts.minikube?.secrets || secretsInventory.projectSecrets)(pool, user, id);
  return { code: r.code, body: { ...base(t), ...r.body, cluster: 'minikube' } };
}

async function monitoringData(pool, user, id, opts = {}) {
  const t = await target(pool, user.id, id, opts.env);
  if (t.code) return t;
  if (t.kind === 'eks') return { code: 200, body: await eksMonitoring(t, readerFor(t, opts), pool, opts.env) };
  const usage = await (opts.minikube?.usage || projectUsage)(pool, user.id, id);
  let events = [];
  try { events = newest(((await (opts.minikube?.json || kubectlJson)(['get', 'events', '-n', t.namespace])).items || []).filter(e => e.metadata?.namespace === t.namespace).map(eventRow), 50); } catch { /* not deployed or not reachable */ }
  return { code: 200, body: { ...base(t), status: usage.body?.status, events: { app: events, cluster: [] }, metrics: usage.body, alerts: { cloudsentinel: await projectAlerts(pool, t.project.id) }, logs: { source: 'Loki', selector: `{namespace="${t.namespace}"}` } } };
}

module.exports = { target, eksReader, kubernetesData, secretsData, monitoringData, eksKubernetes, eksSecrets, eksMonitoring };
