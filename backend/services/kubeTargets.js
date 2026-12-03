'use strict';
// Explicit cluster targeting for every kubectl / helm / minikube call (docs/kube-contexts.md). No step depends on the
// kubectl current context, and nothing in the platform changes it.
//
//   Minikube (DAST test environment, IaC server dry-run, the Minikube views of the Kubernetes / Secrets / Monitoring
//   pages): context DAST_KUBE_CONTEXT (default "minikube"; KUBERNETES_MINIKUBE_CONTEXT is still honoured for the views),
//   minikube profile DAST_MINIKUBE_PROFILE (default: the context name, which is how minikube names its context), the
//   default kubeconfig only.
//   EKS (Promote, auto-deploy destroy, platform and monitoring install, the EKS views): context PROMOTE_KUBE_CONTEXT
//   (default "eks-cloudsentinel"), written by `aws eks update-kubeconfig --kubeconfig <EKS_KUBECONFIG> --alias <ctx>`
//   into its own file (default ~/.kube/cloudsentinel-eks.yaml) so the user's kubeconfig and its current context are
//   never modified. EKS calls see KUBECONFIG=<EKS_KUBECONFIG>:<default kubeconfig> (the EKS file first, so a stale
//   entry of the same name in the default file never wins).
const os = require('node:os');
const path = require('node:path');

const CONTEXT_RE = /^[A-Za-z0-9._@:-]{1,100}$/;
const valid = (v, def) => (CONTEXT_RE.test(String(v || '')) ? String(v) : def);

function dastContext(env = process.env) { return valid(env.DAST_KUBE_CONTEXT, 'minikube'); }
function minikubeProfile(env = process.env) { return valid(env.DAST_MINIKUBE_PROFILE, dastContext(env)); }
// Read-only Minikube views (Kubernetes, Secrets, Monitoring pages): KUBERNETES_MINIKUBE_CONTEXT, else the DAST context.
function minikubeViewContext(env = process.env) { return valid(env.KUBERNETES_MINIKUBE_CONTEXT, dastContext(env)); }
function eksContext(env = process.env) { return valid(env.PROMOTE_KUBE_CONTEXT, 'eks-cloudsentinel'); }

function defaultKubeconfig(env = process.env) {
  return env.KUBECONFIG || path.join(env.HOME || os.homedir(), '.kube', 'config');
}
function eksKubeconfigFile(env = process.env) {
  const v = String(env.EKS_KUBECONFIG || '').replace(/^~(?=\/|$)/, env.HOME || os.homedir());
  return path.isAbsolute(v) && !v.includes(':') ? v : path.join(env.HOME || os.homedir(), '.kube', 'cloudsentinel-eks.yaml');
}
// KUBECONFIG value for a call on `context`: the EKS file first for the EKS context, the default kubeconfig otherwise.
function kubeconfigFor(context, env = process.env) {
  const base = defaultKubeconfig(env);
  return context === eksContext(env) ? `${eksKubeconfigFile(env)}:${base}` : base;
}

// Arguments with the explicit target. kubectl: --context (except `kubectl config ...`, which never needs a server and
// never selects the current context here); helm: --kube-context; minikube: -p <profile>. Anything else unchanged.
// An argument list that already names a target is left as it is.
function withTarget(cmd, args, { context, profile }) {
  const bin = path.basename(String(cmd));
  const a = [...args];
  if (bin === 'kubectl') {
    if (a[0] === 'config' || a.some(x => x === '--context' || String(x).startsWith('--context='))) return a;
    return ['--context', context, ...a];
  }
  if (bin === 'helm') return a.some(x => x === '--kube-context' || String(x).startsWith('--kube-context=')) ? a : ['--kube-context', context, ...a];
  if (bin === 'minikube') return a.some(x => x === '-p' || x === '--profile' || String(x).startsWith('--profile=')) ? a : ['-p', profile, ...a];
  return a;
}

// Wraps a runner (label, cmd, args, cwd, timeout) so that every kubectl / helm / minikube call targets the DAST
// Minikube cluster.
function dastRunner(execute, env = process.env) {
  const target = { context: dastContext(env), profile: minikubeProfile(env) };
  const wrapped = (label, cmd, args, cwd, timeout) => execute(label, cmd, withTarget(cmd, args, target), cwd, timeout);
  wrapped.target = target;
  return wrapped;
}

// Fail early when the DAST test cluster is not usable: the context must exist in the kubeconfig and
// `kubectl --context <ctx> get ns` must succeed. Throws a non-retryable error with a clear message.
async function assertDastCluster(execute, cwd, env = process.env) {
  const ctx = dastContext(env);
  const fail = (detail, code) => Object.assign(new Error(`DAST test cluster '${ctx}' is not reachable: ${detail}`), { code, nonRetryable: true });
  let names = '';
  try {
    names = String(await execute('kubectl config get-contexts', 'kubectl', ['config', 'get-contexts', '-o', 'name'], cwd, 15000));
  } catch (e) {
    throw fail(`the kubeconfig could not be read (${clip(e.message)})`, 'DAST_CLUSTER_CONTEXT_MISSING');
  }
  if (!names.split(/\r?\n/).map(s => s.trim()).includes(ctx)) {
    throw fail(`there is no kubectl context named '${ctx}'. Start it with "minikube start -p ${minikubeProfile(env)}" or set DAST_KUBE_CONTEXT`, 'DAST_CLUSTER_CONTEXT_MISSING');
  }
  try {
    await execute('kubectl get ns', 'kubectl', ['--context', ctx, '--request-timeout=15s', 'get', 'ns', '-o', 'name'], cwd, 30000);
  } catch (e) {
    throw fail(`"kubectl --context ${ctx} get ns" failed (${clip(e.message)}). Is Minikube running? Check "minikube status -p ${minikubeProfile(env)}"`, 'DAST_CLUSTER_UNREACHABLE');
  }
  return { context: ctx };
}
const clip = s => String(s || '').replace(/\s+/g, ' ').slice(0, 240);

module.exports = { dastContext, minikubeProfile, minikubeViewContext, eksContext, eksKubeconfigFile, defaultKubeconfig, kubeconfigFor, withTarget, dastRunner, assertDastCluster, CONTEXT_RE };
