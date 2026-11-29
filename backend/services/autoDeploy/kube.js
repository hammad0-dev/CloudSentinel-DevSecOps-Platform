'use strict';
// Kubernetes side of a project destroy. Works only inside the project's own namespace cloudsentinel-p-<id>, derived
// from the validated numeric project id (never from request text), always with the explicit --context, and never
// touches cluster-scoped objects (nodes, CRDs, policies, other namespaces): the shared cluster and platform cannot be
// destroyed through here.
//
// Order: delete every Service in the namespace and wait (the AWS load-balancer cleanup finalizer keeps a LoadBalancer
// Service until its load balancer is deleted, so a finished delete means the load balancer is gone), check that no
// Service is left, then delete the namespace (Deployment, pods, RBAC). No AWS API is called here.
const os = require('node:os');
const { exec } = require('../promoteStage');

const namespaceFor = projectId => {
  if (!Number.isSafeInteger(projectId) || projectId < 1) throw Object.assign(new Error('Invalid project'), { safe: true, status: 400 });
  return `cloudsentinel-p-${projectId}`;
};
const NS = /^cloudsentinel-p-[1-9][0-9]*$/;

// http://<load-balancer host>[:port] from Service objects (first LoadBalancer Service that has an ingress).
const HOST = /^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$/;
function liveUrlFrom(items) {
  for (const svc of items || []) {
    if (svc?.spec?.type !== 'LoadBalancer') continue;
    const ing = (svc.status?.loadBalancer?.ingress || [])[0] || {};
    const host = String(ing.hostname || ing.ip || '').toLowerCase();
    if (!HOST.test(host)) continue;
    const port = Number(svc.spec.ports?.[0]?.port);
    return `http://${host}${Number.isInteger(port) && port > 0 && port !== 80 ? `:${port}` : ''}`;
  }
  return null;
}

function kubeDestroyAdapter({ context, run = exec, kubectl = process.env.PROMOTE_KUBECTL_BIN || 'kubectl', timeoutSeconds = 600 } = {}) {
  const k = (args, timeout = 60000) => {
    if (!/^[A-Za-z0-9._@:-]{1,100}$/.test(context || '')) return Promise.resolve({ code: 1, stdout: '', stderr: 'kube context not configured' });
    // EKS contexts authenticate through `aws eks get-token`, so the AWS CLI (~/.local/bin) and KUBECONFIG must be visible.
    const env = { PATH: `${os.homedir()}/.local/bin:${process.env.PATH || '/usr/bin:/bin'}`, HOME: os.homedir(), ...(process.env.KUBECONFIG ? { KUBECONFIG: process.env.KUBECONFIG } : {}) };
    return run(kubectl, ['--context', context, ...args], { env, timeout });
  };
  const guard = ns => { if (!NS.test(ns)) throw Object.assign(new Error('Only project namespaces can be removed'), { safe: true, status: 400 }); };
  return {
    async reachable() { return (await k(['get', '--raw', '/readyz', '--request-timeout=15s'], 20000)).code === 0; },
    async removeServices(ns) {
      guard(ns);
      const d = await k(['-n', ns, 'delete', 'service', '--all', '--wait=true', `--timeout=${timeoutSeconds}s`, '--ignore-not-found'], (timeoutSeconds + 30) * 1000);
      if (d.code !== 0 && !/NotFound|not found/i.test(d.stderr)) throw Object.assign(new Error('could not delete the project Service (its load balancer may still exist)'), { safe: true });
      const left = await k(['-n', ns, 'get', 'service', '-o', 'name', '--ignore-not-found']);
      if (left.code !== 0 && !/NotFound|not found/i.test(left.stderr)) throw Object.assign(new Error('could not confirm that the load balancer is gone'), { safe: true });
      if (left.stdout.trim()) throw Object.assign(new Error('a project Service still exists; its load balancer is not gone'), { safe: true });
    },
    // Public URL of the project's LoadBalancer Service, or null while AWS is still provisioning it. Read only.
    async liveUrl(ns) {
      guard(ns);
      const r = await k(['-n', ns, 'get', 'service', '-o', 'json', '--request-timeout=20s'], 30000);
      if (r.code !== 0) return null;
      let items = [];
      try { items = JSON.parse(r.stdout).items || []; } catch { return null; }
      return liveUrlFrom(items);
    },
    async removeNamespace(ns) {
      guard(ns);
      const d = await k(['delete', 'namespace', ns, '--wait=true', `--timeout=${timeoutSeconds}s`, '--ignore-not-found'], (timeoutSeconds + 30) * 1000);
      if (d.code !== 0 && !/NotFound|not found/i.test(d.stderr)) throw Object.assign(new Error('could not delete the project namespace'), { safe: true });
    },
  };
}

module.exports = { kubeDestroyAdapter, namespaceFor, NS, liveUrlFrom };
