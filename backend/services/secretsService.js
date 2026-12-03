'use strict';
// Module 9 / SRS FR-20.1-20.6: one secrets service for Minikube and EKS projects (routes/secrets.js).
//
// Roles (FR-20.5), checked on every endpoint:
//   owner   the project's user             read, set policies, rotate, manage members
//   admin   SECRETS_ADMIN_EMAILS           same as owner, on any project
//   member  project_members row            read-only: metadata (values are always masked), no writes (403)
//   anyone else                            404 (the project's existence is not disclosed)
//
// Values never reach this process except the NEW random values of a rotation, which are generated here and handed
// to kubectl / the rotation script on stdin; they are never logged, stored or returned. Reads use metadata-only
// go-templates (secretsInventory.TEMPLATE, KEY_NAMES_TEMPLATE). Every kubectl call has an explicit --context and the
// project's own namespace cloudsentinel-p-<id> (built from the numeric id).
const crypto = require('node:crypto');
const path = require('node:path');
const inv = require('./secretsInventory');
const cluster = require('./clusterData');

const DAY = 86400e3;
const NS = id => `cloudsentinel-p-${id}`;
const NAME_RE = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;
const TYPE_RE = /^[A-Za-z0-9./_-]{1,100}$/;
const KEY_RE = /^[A-Za-z0-9._-]{1,253}$/;
const AWS_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
// A Secrets Manager name under this project's own prefix cloudsentinel/p-<id>/ (any secret of the project, not only
// app / frontend / backend). Segments start with [A-Za-z0-9_+=@-], so "." / ".." / "*" / "!" (RDS-managed rds!db-*)
// and ARNs never match; at most 8 segments and 512 characters (the Secrets Manager name limit). Same rule as
// scripts/rotate-secret.sh.
const SM_SEGMENT = '[A-Za-z0-9_+=@-][A-Za-z0-9_+=.@-]{0,127}';
const SM_ID = id => ({ test: v => typeof v === 'string' && v.length <= 512 && new RegExp(`^cloudsentinel/p-${id}/${SM_SEGMENT}(/${SM_SEGMENT}){0,7}$`).test(v) });
const PROTECTED = new Set([11, 13, 17]); // same as scripts/rotate-secret.sh
const NOT_ROTATABLE = {
  'kubernetes.io/service-account-token': 'Kubernetes manages service account tokens',
  'kubernetes.io/dockerconfigjson': 'Image pull secrets are registry credentials; rotate them at the registry',
  'kubernetes.io/dockercfg': 'Image pull secrets are registry credentials; rotate them at the registry',
  'kubernetes.io/tls': 'TLS certificates are renewed by their issuer, not with random values',
  'helm.sh/release.v1': 'Helm release records are not credentials',
};
// Names only: one key name per line, never a value.
const KEY_NAMES_TEMPLATE = '{{range $k, $v := .data}}{{$k}}{{"\\n"}}{{end}}';
const undefinedTable = e => e?.code === '42P01';
const fail = (code, error, extra = {}) => ({ code, body: { error, ...extra } });
const iso = d => (d instanceof Date ? d.toISOString() : d ? String(d) : null);
const isoDate = d => (d instanceof Date ? d.toISOString() : String(d)).slice(0, 10);

// ---- roles -----------------------------------------------------------------------------------------------------
async function access(pool, user, id, env = process.env) {
  if (!/^[1-9]\d*$/.test(String(id)) || !Number.isSafeInteger(Number(id))) return fail(400, 'Valid project required');
  const projectId = Number(id);
  const { rows } = await pool.query('SELECT id, user_id FROM projects WHERE id = $1', [projectId]);
  if (!rows.length) return fail(404, 'Project not found');
  const ownerId = rows[0].user_id;
  if (ownerId === user?.id) return { projectId, ownerId, role: 'owner' };
  if (inv.isAdmin(user, env)) return { projectId, ownerId, role: 'admin' };
  try {
    const m = await pool.query('SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2', [projectId, user?.id ?? -1]);
    if (m.rows[0]?.role === 'member') return { projectId, ownerId, role: 'member' };
  } catch (e) { if (!undefinedTable(e)) throw e; }
  return fail(404, 'Project not found');
}
const permissions = role => ({ canEditPolicies: role === 'owner' || role === 'admin', canRotate: role === 'owner' || role === 'admin', canManageMembers: role === 'owner' || role === 'admin' });
const readOnly = a => fail(403, 'Read-only access: only the project owner or a platform admin can change secrets', { role: a.role });

// ---- kubectl ---------------------------------------------------------------------------------------------------
// deps.kubectl(context, args, { input }) -> stdout. context null = args already carry it (secretsInventory reads).
function defaultKubectl() {
  const { exec } = require('./promoteStage');
  const os = require('node:os');
  const baseEnv = { PATH: `${os.homedir()}/.local/bin:${process.env.PATH || '/usr/bin:/bin'}`, HOME: os.homedir() };
  const bin = process.env.PROMOTE_KUBECTL_BIN || 'kubectl';
  return async (context, args, { input } = {}) => {
    // kubectl cannot open /dev/stdin when Node's stdin is a socket (ENXIO), so the patch goes through a private file
    // like scripts/rotate-secret.sh: RAM-backed XDG_RUNTIME_DIR when available, dir 0700, file 0600, removed after.
    let dir = null, argv = args;
    if (input !== undefined && args.includes('/dev/stdin')) {
      const fs = require('node:fs');
      dir = fs.mkdtempSync(path.join(process.env.XDG_RUNTIME_DIR && fs.existsSync(process.env.XDG_RUNTIME_DIR) ? process.env.XDG_RUNTIME_DIR : os.tmpdir(), 'cs-rotate-'));
      fs.chmodSync(dir, 0o700);
      const file = path.join(dir, 'patch.json');
      fs.writeFileSync(file, input, { mode: 0o600 });
      argv = args.map(a => (a === '/dev/stdin' ? file : a));
    }
    try {
      const env = { ...baseEnv, KUBECONFIG: require('./kubeTargets').kubeconfigFor(context || '') };
      const r = await exec(bin, context ? ['--context', context, '--request-timeout=10s', ...argv] : argv, { env, input: dir ? undefined : input, timeout: 30000 });
      if (r.code !== 0) throw Object.assign(new Error(String(r.stderr || 'kubectl failed').replace(/[A-Za-z0-9+/=]{32,}/g, '[REDACTED]').slice(0, 300)), { stderr: r.stderr });
      return r.stdout;
    } finally { if (dir) require('node:fs').rmSync(dir, { recursive: true, force: true }); }
  };
}
// Writes allowed by the rotation: patch the Secret's data, force an ExternalSecret sync, restart a Deployment.
function assertWrite(args, ns) {
  const nsAt = args.indexOf('-n');
  if (nsAt < 0 || args[nsAt + 1] !== ns) throw new Error('write outside the project namespace');
  const ok = (args[0] === 'patch' && args[1] === 'secret' && NAME_RE.test(args[2]) && args.includes('--patch-file'))
    || (args[0] === 'create' && args[1] === '-f' && args[2] === '/dev/stdin' && args.length === 5)
    || (args[0] === 'annotate' && args[1] === 'externalsecret' && NAME_RE.test(args[2]) && /^force-sync=\d+$/.test(args[3]))
    || (args[0] === 'rollout' && args[1] === 'restart' && /^deployment\/[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(args[2]));
  if (!ok) throw new Error('write not allowed');
}

// ---- where the project runs, and its secrets -------------------------------------------------------------------
async function locate(pool, a, deps) {
  const t = await cluster.target(pool, a.ownerId, a.projectId, deps.env);
  if (t.code) return { kind: 'minikube', context: require('./kubeTargets').minikubeViewContext(deps.env), namespace: NS(a.projectId), project: { id: a.projectId } };
  return t;
}
const readerFor = (t, deps) => ({ text: args => deps.kubectl(t.context, args), json: async args => JSON.parse(await deps.kubectl(t.context, [...args, '-o', 'json'])) });

// { status, reason?, secrets: rows (metadata), context, namespaces }
async function readSecrets(pool, t, deps) {
  if (t.kind === 'eks') {
    const body = await cluster.eksSecrets(t, readerFor(t, deps), pool, deps.now());
    return { status: body.status, reason: body.reason, context: t.context, namespaces: body.status === 'observed' ? [t.namespace] : [], secrets: body.secrets || [] };
  }
  try {
    const listing = await inv.listSecrets(t.project.id, args => deps.kubectl(null, args));
    return { status: listing.namespaces.length ? 'observed' : 'not_deployed', context: listing.context, namespaces: listing.namespaces, secrets: listing.secrets };
  } catch (e) {
    return { status: 'not_connected', context: t.context, namespaces: [], secrets: [], reason: e.code === 'CONTEXT_MISSING' ? `The kube context ${t.context} does not exist` : `Kubernetes unavailable on ${t.context} or namespace ownership unverifiable` };
  }
}

// ---- injection: which secrets each Deployment's pods receive (names only) ---------------------------------------
function injectionFrom(json, ns) {
  const clip = s => String(s ?? '').slice(0, 253);
  return (json?.items || []).filter(d => d.metadata?.namespace === ns).map(d => {
    const spec = d.spec?.template?.spec || {};
    const refs = [], seen = new Set();
    const add = r => { const k = JSON.stringify(r); if (!seen.has(k)) { seen.add(k); refs.push(r); } };
    const containers = [...(spec.initContainers || []), ...(spec.containers || [])];
    for (const c of containers) {
      for (const ef of c.envFrom || []) if (ef.secretRef?.name) add({ secret: clip(ef.secretRef.name), via: 'envFrom', container: clip(c.name) });
      for (const e of c.env || []) if (e.valueFrom?.secretKeyRef?.name) add({ secret: clip(e.valueFrom.secretKeyRef.name), via: 'env', container: clip(c.name), key: clip(e.valueFrom.secretKeyRef.key), variable: clip(e.name) });
    }
    const mountsOf = vol => containers.flatMap(c => (c.volumeMounts || []).filter(m => m.name === vol).map(m => ({ container: clip(c.name), mountPath: clip(m.mountPath) })));
    for (const v of spec.volumes || []) {
      const names = [v.secret?.secretName, ...((v.projected?.sources || []).map(s => s.secret?.name))].filter(Boolean);
      for (const n of names) { const m = mountsOf(v.name); add({ secret: clip(n), via: 'volume', volume: clip(v.name), ...(m[0] || {}) }); }
    }
    for (const p of spec.imagePullSecrets || []) if (p.name) add({ secret: clip(p.name), via: 'imagePullSecret' });
    return { deployment: clip(d.metadata?.name), secrets: refs };
  });
}
async function readInjection(t, deps) {
  try {
    const json = JSON.parse(await deps.kubectl(t.context, ['get', 'deployments', '-n', t.namespace, '-o', 'json']));
    return { status: 'observed', deployments: injectionFrom(json, t.namespace) };
  } catch { return { status: 'not_connected', deployments: [], reason: 'Deployments could not be read' }; }
}
const usedByMap = injection => {
  const m = new Map();
  for (const d of injection.deployments) for (const r of d.secrets) { const { secret, ...rest } = r; if (!m.has(secret)) m.set(secret, []); m.get(secret).push({ deployment: d.deployment, ...rest }); }
  return m;
};

// ---- policies and history --------------------------------------------------------------------------------------
async function optionalRows(pool, sql, params) {
  try { return { available: true, rows: (await pool.query(sql, params)).rows }; }
  catch (e) { if (undefinedTable(e)) return { available: false, rows: [] }; throw e; }
}
async function loadState(pool, projectId) {
  const [own, types, rotations] = await Promise.all([
    optionalRows(pool, 'SELECT namespace, secret_name, rotation_days, expires_at, updated_at FROM secret_policies WHERE project_id = $1', [projectId]),
    optionalRows(pool, 'SELECT secret_type, rotation_days, updated_at FROM secret_type_policies WHERE project_id = $1', [projectId]),
    optionalRows(pool, 'SELECT DISTINCT ON (namespace, secret_name) namespace, secret_name, target, rotated_at, rotated_by_email FROM secret_rotations WHERE project_id = $1 ORDER BY namespace, secret_name, rotated_at DESC', [projectId]),
  ]);
  return {
    policiesAvailable: own.available, typePoliciesAvailable: types.available, rotationsAvailable: rotations.available,
    own: new Map(own.rows.map(r => [`${r.namespace}/${r.secret_name}`, r])),
    types: new Map(types.rows.map(r => [r.secret_type, r])),
    rotations: new Map(rotations.rows.map(r => [`${r.namespace}/${r.secret_name}`, r])),
  };
}
// The policy that applies: the secret's own, else its type's (inherited; a secret created later gets it too).
function effectivePolicy(row, state) {
  const own = state.own.get(`${row.namespace}/${row.name}`);
  if (own) return { rotationDays: own.rotation_days, expiresAt: own.expires_at ? isoDate(own.expires_at) : null, updatedAt: iso(own.updated_at), inherited: false };
  const t = state.types.get(row.type);
  if (t) return { rotationDays: t.rotation_days, expiresAt: null, updatedAt: iso(t.updated_at), inherited: true, fromType: row.type };
  return null;
}
function rotatableReason(row) {
  if (NOT_ROTATABLE[row.type]) return NOT_ROTATABLE[row.type];
  if (!row.keysCount) return 'The secret has no keys to rotate';
  return null;
}
function decorate(rows, state, a, usedBy, now) {
  const perms = permissions(a.role);
  return rows.map(r => {
    const policy = effectivePolicy(r, state);
    const rot = state.rotations.get(`${r.namespace}/${r.name}`);
    const lastChangedAt = [r.lastChangedAt, iso(rot?.rotated_at)].filter(Boolean).sort().at(-1) || null;
    const blocked = rotatableReason(r);
    return { namespace: r.namespace, name: r.name, type: r.type, source: r.source, keysCount: r.keysCount, value: inv.MASK,
      createdAt: r.createdAt || null, ageDays: r.createdAt ? Math.floor((now - Date.parse(r.createdAt)) / DAY) : null, lastChangedAt,
      externalSecret: r.externalSecret || null, policy,
      rotation: inv.rotationStatus(policy?.rotationDays, lastChangedAt, now), expiry: inv.expiryStatus(policy?.expiresAt, now),
      lastRotation: rot ? { at: iso(rot.rotated_at), by: rot.rotated_by_email || null, target: rot.target } : null,
      usedBy: usedBy.get(r.name) || [],
      role: a.role, canEditPolicies: perms.canEditPolicies && state.policiesAvailable, canRotate: perms.canRotate && !blocked && state.rotationsAvailable,
      rotateBlockedReason: perms.canRotate ? (blocked || (state.rotationsAvailable ? null : 'Rotation history table missing (migration 031)')) : 'Read-only access' };
  });
}

// ---- endpoints -------------------------------------------------------------------------------------------------
function withDefaults(deps = {}) {
  return { env: process.env, now: () => new Date(), kubectl: deps.kubectl || defaultKubectl(), script: deps.script || defaultScript(), log: require('./securityLog'), ...deps };
}

async function list(pool, user, id, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  const now = deps.now();
  const t = await locate(pool, a, deps);
  const [listing, state] = await Promise.all([readSecrets(pool, t, deps), loadState(pool, a.projectId)]);
  const injection = listing.status === 'observed' ? await readInjection(t, deps) : { status: listing.status, deployments: [] };
  const perms = permissions(a.role);
  return { code: 200, body: {
    projectId: a.projectId, role: a.role, ...perms, canEditPolicies: perms.canEditPolicies && state.policiesAvailable,
    cluster: t.kind, clusterType: t.kind === 'eks' ? 'AWS EKS' : 'Local Minikube', context: listing.context, namespace: t.namespace, namespaces: listing.namespaces,
    status: listing.status, ...(listing.reason ? { reason: listing.reason } : {}), observedAt: now.toISOString(), expiryWarnDays: inv.warnDays(deps.env),
    policiesAvailable: state.policiesAvailable, typePoliciesAvailable: state.typePoliciesAvailable,
    typePolicies: [...state.types.values()].map(r => ({ type: r.secret_type, rotationDays: r.rotation_days, updatedAt: iso(r.updated_at) })),
    secrets: decorate(listing.secrets, state, a, usedByMap(injection), now), injection,
    create: { targets: awsAvailable(t, deps.env) ? ['kubernetes', 'aws-secrets-manager', 'both'] : ['kubernetes'], encryption: Object.fromEntries(['kubernetes', 'aws-secrets-manager', 'both'].map(x => [x, encryptionText(t.kind, x)])) } } };
}

async function findSecret(pool, a, namespace, name, deps) {
  if (namespace !== NS(a.projectId)) return { refusal: fail(400, 'Namespace does not belong to this project') };
  const t = await locate(pool, a, deps);
  const listing = await readSecrets(pool, t, deps);
  if (listing.status !== 'observed') return { refusal: fail(503, 'Kubernetes unavailable; the secret could not be verified') };
  const row = listing.secrets.find(s => s.namespace === namespace && s.name === name);
  if (!row) return { refusal: fail(404, 'Secret not found in this project namespace') };
  return { t, row };
}

async function setPolicy(pool, user, id, body, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  const v = inv.validatePolicy(body);
  if (typeof v === 'string') return fail(400, v);
  const found = await findSecret(pool, a, v.namespace, v.name, deps);
  if (found.refusal) return found.refusal;
  try {
    if (v.rotationDays === null && v.expiresAt === null) await pool.query('DELETE FROM secret_policies WHERE project_id = $1 AND namespace = $2 AND secret_name = $3', [a.projectId, v.namespace, v.name]);
    else await pool.query(`INSERT INTO secret_policies (project_id, namespace, secret_name, rotation_days, expires_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (project_id, namespace, secret_name) DO UPDATE SET rotation_days = EXCLUDED.rotation_days, expires_at = EXCLUDED.expires_at, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [a.projectId, v.namespace, v.name, v.rotationDays, v.expiresAt, user.id]);
  } catch (e) { if (undefinedTable(e)) return fail(503, 'Secret policies are unavailable: apply the secrets migrations (npm run migrate:secrets)'); throw e; }
  const state = await loadState(pool, a.projectId);
  const [secret] = decorate([found.row], state, a, new Map(), deps.now());
  return { code: 200, body: { projectId: a.projectId, cluster: found.t.kind, secret, policy: secret.policy, role: a.role, canEditPolicies: secret.canEditPolicies } };
}

async function setTypePolicy(pool, user, id, body, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  const type = body?.type;
  let days = body?.rotationDays;
  if (typeof type !== 'string' || !TYPE_RE.test(type)) return fail(400, 'type must be a Kubernetes Secret type');
  if (days === '' || days === undefined) days = null;
  if (days !== null && !(Number.isInteger(Number(days)) && Number(days) >= 1 && Number(days) <= 3650)) return fail(400, 'rotationDays must be a whole number from 1 to 3650, or empty');
  try {
    if (days === null) await pool.query('DELETE FROM secret_type_policies WHERE project_id = $1 AND secret_type = $2', [a.projectId, type]);
    else await pool.query(`INSERT INTO secret_type_policies (project_id, secret_type, rotation_days, updated_by) VALUES ($1, $2, $3, $4)
      ON CONFLICT (project_id, secret_type) DO UPDATE SET rotation_days = EXCLUDED.rotation_days, updated_by = EXCLUDED.updated_by, updated_at = NOW()`, [a.projectId, type, Number(days), user.id]);
  } catch (e) { if (undefinedTable(e)) return fail(503, 'Type policies are unavailable: apply the secrets migrations (npm run migrate:secrets)'); throw e; }
  return { code: 200, body: { projectId: a.projectId, type, rotationDays: days === null ? null : Number(days), role: a.role, canEditPolicies: true } };
}

async function injection(pool, user, id, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  const t = await locate(pool, a, deps);
  return { code: 200, body: { projectId: a.projectId, role: a.role, cluster: t.kind, namespace: t.namespace, ...(await readInjection(t, deps)) } };
}

// ---- rotation (FR-20.3) ----------------------------------------------------------------------------------------
function defaultScript() {
  const { exec } = require('./promoteStage');
  const os = require('node:os');
  const file = path.join(__dirname, '../../scripts/rotate-secret.sh');
  return args => exec('bash', [file, ...args], { env: { PATH: `${os.homedir()}/.local/bin:/usr/local/bin:/usr/bin:/bin`, HOME: os.homedir(), ...(process.env.XDG_RUNTIME_DIR ? { XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR } : {}) }, timeout: 120000 });
}
const randomValue = () => crypto.randomBytes(24).toString('base64url');

async function rotate(pool, user, id, name, body, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  if (typeof name !== 'string' || !NAME_RE.test(name) || name.length > 253) return fail(400, 'Invalid secret name');
  const namespace = body?.namespace || NS(a.projectId);
  const found = await findSecret(pool, a, namespace, name, deps);
  if (found.refusal) return found.refusal;
  const { t, row } = found;
  const blocked = rotatableReason(row);
  if (blocked) return fail(409, `This secret cannot be rotated here: ${blocked}`);
  if (PROTECTED.has(a.projectId)) return fail(409, `Project ${a.projectId} is protected; its secrets are not rotated`);
  const write = (args, opts) => { assertWrite(args, t.namespace); return deps.kubectl(t.context, args, opts); };

  // Key NAMES only (never values).
  const keys = String(await deps.kubectl(t.context, ['get', 'secret', name, '-n', t.namespace, '-o', `go-template=${KEY_NAMES_TEMPLATE}`])).split('\n').map(s => s.trim()).filter(Boolean);
  if (!keys.length || keys.length > 50 || keys.some(k => !KEY_RE.test(k))) return fail(409, 'The secret has no rotatable keys');

  // Managed by an ExternalSecret? Then the source of truth is AWS Secrets Manager.
  let external = null;
  try {
    const es = await deps.kubectl(t.context, ['get', 'externalsecrets.external-secrets.io', '-n', t.namespace, '-o', 'json']);
    external = (JSON.parse(es).items || []).find(x => (x.spec?.target?.name || x.metadata?.name) === name) || null;
  } catch { external = null; } // ESO not installed: a plain Kubernetes Secret
  let target, versionId = null;
  if (external) {
    const remote = [...(external.spec?.dataFrom || []).map(d => d.extract?.key), ...(external.spec?.data || []).map(d => d.remoteRef?.key)].filter(Boolean);
    if (remote.some(k => /rds!db-/.test(k))) return fail(409, 'This secret is the RDS-managed database password; rotate it in Amazon RDS');
    const secretId = remote[0];
    if (remote.length !== 1 || !SM_ID(a.projectId).test(secretId || '')) return fail(409, `The ExternalSecret does not point to a Secrets Manager secret of this project (cloudsentinel/p-${a.projectId}/...)`);
    if (keys.some(k => !AWS_KEY_RE.test(k))) return fail(409, 'Key names must be upper-case environment variable names to rotate in Secrets Manager');
    const profile = /^[A-Za-z0-9_-]{1,64}$/.test(deps.env.SECRETS_ROTATE_AWS_PROFILE || '') ? deps.env.SECRETS_ROTATE_AWS_PROFILE : 'cloudsentinel-dev';
    const r = await deps.script(['--secret-id', secretId, ...keys.flatMap(k => ['--key', k]), '--profile', profile]);
    if (r.code !== 0) return fail(502, `Secrets Manager rotation failed: ${String(r.stderr || '').replace(/[A-Za-z0-9+/=]{32,}/g, '[REDACTED]').trim().slice(0, 200) || 'unknown error'}`);
    versionId = (String(r.stdout).match(/rotated:\s*\S+\s+([A-Za-z0-9-]{1,64})\s*$/m) || [])[1] || null;
    await write(['annotate', 'externalsecret', external.metadata.name, `force-sync=${Math.floor(deps.now().getTime() / 1000)}`, '--overwrite', '-n', t.namespace]);
    target = 'aws-secrets-manager';
  } else {
    // New random value per key, on stdin only.
    const patch = JSON.stringify({ data: Object.fromEntries(keys.map(k => [k, Buffer.from(randomValue()).toString('base64')])) });
    await write(['patch', 'secret', name, '--type', 'merge', '--patch-file', '/dev/stdin', '-n', t.namespace], { input: patch });
    target = 'kubernetes';
  }
  // Pods read secrets at start (env) or via the kubelet (volumes): restart the Deployments that use it.
  const inj = await readInjection(t, deps);
  const restarted = inj.deployments.filter(d => d.secrets.some(s => s.secret === name)).map(d => d.deployment).filter(d => /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(d));
  for (const d of restarted) await write(['rollout', 'restart', `deployment/${d}`, '-n', t.namespace]);
  let rotatedAt = deps.now().toISOString();
  try {
    const rec = await pool.query(`INSERT INTO secret_rotations (project_id, namespace, secret_name, target, keys_rotated, restarted, version_id, rotated_by, rotated_by_email)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING rotated_at`, [a.projectId, t.namespace, name, target, keys.length, restarted, versionId, user.id, user.email || null]);
    rotatedAt = iso(rec.rows[0]?.rotated_at) || rotatedAt;
  } catch (e) { if (!undefinedTable(e)) throw e; }
  deps.log.logEvent?.({ event: 'secret_rotated', projectId: a.projectId, userId: user.id, detail: { namespace: t.namespace, secret: name, target, keys: keys.length, restarted: restarted.length, role: a.role } });
  return { code: 200, body: { projectId: a.projectId, namespace: t.namespace, name, cluster: t.kind, target, keysRotated: keys.length, restarted, versionId, rotatedAt, rotatedBy: user.email || `user:${user.id}`, role: a.role } };
}

// ---- add a secret (FR-20.1) -------------------------------------------------------------------------------------
// targets: kubernetes (a Secret in the project namespace), aws-secrets-manager (KMS-encrypted; on EKS also an
// ExternalSecret so pods can use it), both. The values go only to kubectl / the creation script on stdin (private
// file); the response and the log carry the key COUNT, never names' values. Policy (rotation, expiry) set at creation.
const awsAvailable = (t, env) => t.kind === 'eks' || env.SECRETS_AWS_ENABLED === 'on';
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const TARGETS = ['kubernetes', 'aws-secrets-manager', 'both'];
function encryptionText(kind, target) {
  const k8s = kind === 'eks' ? 'Kubernetes Secret on EKS: API data is envelope-encrypted at rest by EKS (AWS-owned KMS key)' : 'Kubernetes Secret on Minikube: stored base64-encoded in etcd, not encrypted at rest; choose AWS Secrets Manager for encryption';
  const sm = 'AWS Secrets Manager: encrypted with KMS';
  return target === 'kubernetes' ? k8s : target === 'aws-secrets-manager' ? sm : `${sm}; ${k8s}`;
}
function defaultCreateScript() {
  const { exec } = require('./promoteStage');
  const os = require('node:os');
  const file = path.join(__dirname, '../../scripts/create-secret.sh');
  return (args, input) => exec('bash', [file, ...args], { input, env: { PATH: `${os.homedir()}/.local/bin:/usr/local/bin:/usr/bin:/bin`, HOME: os.homedir(), ...(process.env.XDG_RUNTIME_DIR ? { XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR } : {}) }, timeout: 120000 });
}
async function createSecret(pool, user, id, body, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  const name = String(body?.name || '');
  if (!NAME_RE.test(name) || name.length > 63) return fail(400, 'Name must be lower-case letters, digits and dashes (at most 63)');
  const target = TARGETS.includes(body?.target) ? body.target : 'kubernetes';
  const values = body?.values && typeof body.values === 'object' && !Array.isArray(body.values) ? body.values : null;
  const keys = values ? Object.keys(values) : [];
  if (!keys.length || keys.length > 20) return fail(400, 'Give 1 to 20 keys');
  if (keys.some(k => !ENV_KEY_RE.test(k))) return fail(400, 'Key names must be letters, digits, dot, dash or underscore (start with a letter or underscore)');
  if (keys.some(k => typeof values[k] !== 'string' || !values[k].length || Buffer.byteLength(values[k]) > 8192)) return fail(400, 'Every value must be a non-empty string of at most 8 KiB');
  const policy = inv.validatePolicy({ namespace: NS(a.projectId), name, rotationDays: body?.rotationDays, expiresAt: body?.expiresAt });
  if (typeof policy === 'string') return fail(400, policy);
  if (PROTECTED.has(a.projectId)) return fail(409, `Project ${a.projectId} is protected`);
  const t = await locate(pool, a, deps);
  if (target !== 'kubernetes' && !awsAvailable(t, deps.env)) return fail(409, 'AWS Secrets Manager is not enabled for this project (it is used for EKS projects, or when the server allows it)');
  const listing = await readSecrets(pool, t, deps);
  if (listing.status !== 'observed') return fail(503, listing.status === 'not_deployed' ? 'The project is not deployed yet, so its namespace does not exist' : 'Kubernetes unavailable; the secret was not created');
  if (listing.secrets.some(x => x.name === name)) return fail(409, 'A secret with this name already exists in the project namespace');
  const write = (args, opts) => { assertWrite(args, t.namespace); return deps.kubectl(t.context, args, opts); };
  const labels = { 'managed-by': 'cloudsentinel', 'cloudsentinel.io/project-id': String(a.projectId), 'cloudsentinel.io/created-from': 'secrets-page' };
  let versionId = null, awsSecretId = null;
  if (target !== 'kubernetes') {
    awsSecretId = `cloudsentinel/p-${a.projectId}/${name}`;
    const profile = /^[A-Za-z0-9_-]{1,64}$/.test(deps.env.SECRETS_ROTATE_AWS_PROFILE || '') ? deps.env.SECRETS_ROTATE_AWS_PROFILE : 'cloudsentinel-dev';
    const r = await (deps.createScript || defaultCreateScript())(['--secret-id', awsSecretId, '--profile', profile], JSON.stringify(values));
    if (r.code !== 0) return fail(/already exists/.test(r.stderr || '') ? 409 : 502, `Secrets Manager: ${String(r.stderr || 'creation failed').replace(/[A-Za-z0-9+/=]{32,}/g, '[REDACTED]').trim().slice(0, 200)}`);
    versionId = (String(r.stdout).match(/created:\s*\S+\s+([A-Za-z0-9-]{1,64})\s*$/m) || [])[1] || null;
  }
  if (target !== 'kubernetes' && t.kind === 'eks') {
    // Pods read it through the External Secrets Operator (the cluster's ClusterSecretStore).
    const es = { apiVersion: 'external-secrets.io/v1', kind: 'ExternalSecret', metadata: { name, namespace: t.namespace, labels },
      spec: { refreshInterval: '1m', secretStoreRef: { kind: 'ClusterSecretStore', name: require('./eksManifests').STORE }, target: { name, creationPolicy: 'Owner' }, dataFrom: [{ extract: { key: awsSecretId } }] } };
    await write(['create', '-f', '/dev/stdin', '-n', t.namespace], { input: JSON.stringify(es) });
  }
  if (target === 'kubernetes' || (target === 'both' && t.kind !== 'eks')) {
    const secret = { apiVersion: 'v1', kind: 'Secret', type: 'Opaque', metadata: { name, namespace: t.namespace, labels }, data: Object.fromEntries(keys.map(k => [k, Buffer.from(values[k]).toString('base64')])) };
    await write(['create', '-f', '/dev/stdin', '-n', t.namespace], { input: JSON.stringify(secret) });
  }
  let saved = null;
  if (policy.rotationDays !== null || policy.expiresAt !== null) {
    try {
      await pool.query(`INSERT INTO secret_policies (project_id, namespace, secret_name, rotation_days, expires_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (project_id, namespace, secret_name) DO UPDATE SET rotation_days = EXCLUDED.rotation_days, expires_at = EXCLUDED.expires_at, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
        [a.projectId, t.namespace, name, policy.rotationDays, policy.expiresAt, user.id]);
      saved = { rotationDays: policy.rotationDays, expiresAt: policy.expiresAt };
    } catch (e) { if (!undefinedTable(e)) throw e; }
  }
  deps.log.logEvent?.({ event: 'secret_created', projectId: a.projectId, userId: user.id, detail: { namespace: t.namespace, secret: name, target, keys: keys.length, role: a.role } });
  return { code: 201, body: { projectId: a.projectId, namespace: t.namespace, name, cluster: t.kind, target, keys: keys.length, versionId, awsSecretId,
    encryption: encryptionText(t.kind, target), policy: saved, createdBy: user.email || `user:${user.id}`, role: a.role } };
}

// ---- members (FR-20.5) -----------------------------------------------------------------------------------------
async function members(pool, user, id, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  const r = await optionalRows(pool, 'SELECT m.user_id, u.full_name, u.email, m.created_at FROM project_members m JOIN users u ON u.id = m.user_id WHERE m.project_id = $1 ORDER BY m.created_at', [a.projectId]);
  if (!r.available) return fail(503, 'Project members are unavailable: apply the secrets migrations (npm run migrate:secrets)');
  return { code: 200, body: { projectId: a.projectId, role: a.role, canManageMembers: permissions(a.role).canManageMembers, members: r.rows.map(m => ({ userId: m.user_id, name: m.full_name, email: a.role === 'member' ? null : m.email, role: 'member', addedAt: iso(m.created_at) })) } };
}
async function addMember(pool, user, id, body, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  const email = String(body?.email || '').trim().toLowerCase();
  if (!/^[^\s@]{1,64}@[^\s@]{1,150}$/.test(email)) return fail(400, 'A valid email is required');
  const u = await pool.query('SELECT id FROM users WHERE lower(email) = $1', [email]);
  if (!u.rows.length) return fail(404, 'No CloudSentinel user has that email');
  if (u.rows[0].id === a.ownerId) return fail(400, 'The owner already has full access');
  try { await pool.query('INSERT INTO project_members (project_id, user_id, role, added_by) VALUES ($1, $2, \'member\', $3) ON CONFLICT DO NOTHING', [a.projectId, u.rows[0].id, user.id]); }
  catch (e) { if (undefinedTable(e)) return fail(503, 'Project members are unavailable: apply the secrets migrations (npm run migrate:secrets)'); throw e; }
  deps.log.logEvent?.({ event: 'project_member_added', projectId: a.projectId, userId: user.id, detail: { member: u.rows[0].id } });
  return { code: 201, body: { projectId: a.projectId, userId: u.rows[0].id, role: 'member' } };
}
async function removeMember(pool, user, id, memberId, given) {
  const deps = withDefaults(given);
  const a = await access(pool, user, id, deps.env);
  if (a.code) return a;
  if (a.role === 'member') return readOnly(a);
  if (!/^[1-9]\d*$/.test(String(memberId))) return fail(400, 'Valid user required');
  const r = await pool.query('DELETE FROM project_members WHERE project_id = $1 AND user_id = $2', [a.projectId, Number(memberId)]).catch(e => { if (undefinedTable(e)) return { rowCount: 0 }; throw e; });
  if (!r.rowCount) return fail(404, 'Member not found');
  deps.log.logEvent?.({ event: 'project_member_removed', projectId: a.projectId, userId: user.id, detail: { member: Number(memberId) } });
  return { code: 200, body: { projectId: a.projectId, removed: Number(memberId) } };
}
// Projects whose secrets the caller can open: own (owner) and shared (member).
async function accessibleProjects(pool, user) {
  const own = (await pool.query('SELECT id, name FROM projects WHERE user_id = $1 ORDER BY created_at DESC', [user.id])).rows.map(p => ({ ...p, role: 'owner' }));
  const shared = (await optionalRows(pool, 'SELECT p.id, p.name FROM project_members m JOIN projects p ON p.id = m.project_id WHERE m.user_id = $1 ORDER BY p.name', [user.id])).rows.map(p => ({ ...p, role: 'member' }));
  return { code: 200, body: { projects: [...own, ...shared.filter(s => !own.some(o => o.id === s.id))] } };
}

// ---- expiry email (FR-20.6) ------------------------------------------------------------------------------------
// One email per secret and expiry date to the project owner, when the date is within the warning window or passed.
async function expiryEmails({ pool, send, now = new Date(), warn = inv.warnDays() }) {
  const due = await optionalRows(pool, `SELECT s.project_id, s.namespace, s.secret_name, s.expires_at, p.name AS project_name, u.email
    FROM secret_policies s JOIN projects p ON p.id = s.project_id JOIN users u ON u.id = p.user_id
    WHERE s.expires_at IS NOT NULL AND s.expires_at <= ($1::date + $2::int)`, [isoDate(now), warn]);
  const sent = [];
  for (const r of due.rows) {
    const date = isoDate(r.expires_at);
    const claim = await optionalRows(pool, 'INSERT INTO secret_expiry_notices (project_id, namespace, secret_name, expires_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING project_id', [r.project_id, r.namespace, r.secret_name, date]);
    if (!claim.rows.length) continue; // already notified for this date (or the table is missing)
    const status = inv.expiryStatus(date, now, warn);
    const subject = `CloudSentinel: secret ${r.secret_name} in ${r.project_name} ${status.status === 'EXPIRED' ? 'has expired' : 'expires soon'}`;
    const text = `The secret ${r.namespace}/${r.secret_name} of project ${r.project_name} (#${r.project_id}) ${status.text.toLowerCase()} (expiry date ${date}).\n\nRotate it from the Secrets page, then update the expiry date.\nThis message never contains secret values.`;
    const out = await send({ to: r.email, kind: 'secretExpiring', dedupeKey: `secret-expiry:${r.project_id}:${r.namespace}:${r.secret_name}:${date}`, subject, text, html: `<p>${text.replace(/\n\n/g, '</p><p>').replace(/\n/g, '<br>')}</p>` });
    sent.push({ projectId: r.project_id, secret: r.secret_name, expiresAt: date, status: out?.status || 'UNKNOWN' });
  }
  return sent;
}

module.exports = { access, permissions, list, setPolicy, setTypePolicy, injection, rotate, createSecret, encryptionText, members, addMember, removeMember, accessibleProjects, expiryEmails,
  injectionFrom, effectivePolicy, assertWrite, KEY_NAMES_TEMPLATE, NOT_ROTATABLE, _defaultKubectl: defaultKubectl };
