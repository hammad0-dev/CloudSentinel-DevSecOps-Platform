const { spawn } = require('child_process');
const path = require('path');
const os = require('os');
const { getProjectNamespace } = require('./kubernetesNamespace');

const forwards = new Map();
let timer;
function portForProject(projectId) {
  getProjectNamespace(projectId);
  const port = 18000 + projectId;
  if (port > 65535) throw new Error('Project ID exceeds staging port range');
  return port;
}
function ensure(projectId, appName) {
  const port = portForProject(projectId);
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(appName || '')) throw new Error('Invalid staging service name');
  const existing = forwards.get(projectId);
  if (existing?.appName === appName) return existing.ready;
  if (existing) existing.child.kill();
  const child = spawn('kubectl', ['--namespace', getProjectNamespace(projectId), 'port-forward', '--address', '0.0.0.0', `service/${appName}`, `${port}:80`], {
    env: { ...process.env, PATH: `${path.join(os.homedir(), '.local/bin')}:${process.env.PATH || ''}` },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const entry = { child, appName };
  entry.ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => { child.kill(); reject(new Error('Staging port forwarding timed out')); }, 15000);
    const fail = () => { clearTimeout(timeout); reject(new Error(`Staging port ${port} unavailable`)); };
    child.once('error', fail);
    child.once('close', fail);
    const onData = data => {
      if (String(data).includes('Forwarding from')) { clearTimeout(timeout); resolve(port); }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
  });
  forwards.set(projectId, entry);
  const remove = () => { if (forwards.get(projectId) === entry) forwards.delete(projectId); };
  child.once('close', remove);
  child.once('error', remove);
  return entry.ready;
}
function stop(projectId) {
  const entry = forwards.get(projectId);
  forwards.delete(projectId);
  if (entry) entry.child.kill();
}
async function browserAccess(projectId, deployment) {
  if (deployment?.status !== 'SUCCESS' || !deployment.app_name) return {};
  try { return { browser_port: await ensure(projectId, deployment.app_name) }; }
  catch { return { browser_port: null, browser_access_error: 'Staging port forwarding is unavailable; retry shortly.' }; }
}
function start(pool) {
  if (timer) return;
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => {
      for (const entry of forwards.values()) entry.child.kill();
      process.exit(0);
    });
  }
  let running = false;
  const reconcile = async () => {
    if (running) return;
    running = true;
    try {
      const result = await pool.query("SELECT DISTINCT ON (project_id) project_id, app_name FROM deployment_history WHERE status='SUCCESS' AND app_name IS NOT NULL ORDER BY project_id, deployed_at DESC, id DESC");
      await Promise.all(result.rows.map(row => ensure(row.project_id, row.app_name).catch(() => {})));
    } catch (error) { console.warn('[staging-forward] Reconciliation unavailable:', error.message); }
    finally { running = false; }
  };
  reconcile();
  timer = setInterval(reconcile, 10000);
  timer.unref();
}
process.once('exit', () => { for (const entry of forwards.values()) entry.child.kill(); });
module.exports = { stop, ensure, browserAccess, portForProject, start };
