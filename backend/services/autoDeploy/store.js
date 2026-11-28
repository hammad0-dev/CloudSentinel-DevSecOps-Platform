'use strict';
// Persistence for auto-deploy (migration 027). PgStore is used by the server; MemoryStore implements the same
// interface for tests. No email address, secret or cloud identifier is stored here.

const OPEN = ['DEPLOYING', 'ACTIVE', 'DESTROYING', 'DESTROY_FAILED'];
const COLUMNS = ['status', 'plan_hash', 'estimated_hourly_cost', 'applied_at', 'warned_at', 'destroyed_at', 'destroy_reason', 'last_error', 'expires_at'];
const RUN = 'id,project_id,status,stages_completed,failure_reason,source_commit,promote_result';
function limitRefusal(n, { maxActive, maxPerUser }) {
  if (n.project > 0) return 'This project already has a deployment; destroy it first';
  if (n.user >= maxPerUser) return `You already have ${n.user} active deployment(s); the limit is ${maxPerUser}. Destroy one first`;
  if (n.all >= maxActive) return `The shared cluster already runs ${n.all} deployment(s); the limit is ${maxActive}. Try again later`;
  return null;
}

class MemoryStore {
  constructor({ now = () => Date.now(), projects = [], users = [], executions = [] } = {}) { Object.assign(this, { notifications: [], links: [], deployments: [], projects, users, executions, now }); }
  // ---- projects, users, pipeline runs (read only) ----
  async projectById(id) { return this.projects.find(p => p.id === id) || null; }
  async userEmail(userId) { return this.users.find(u => u.id === userId)?.email || null; }
  async latestExecution(projectId) { return [...this.executions].filter(e => e.project_id === projectId).sort((a, b) => b.id - a.id)[0] || null; }
  async executionById(id) { return this.executions.find(e => e.id === id) || null; }
  async latestPassingRun(projectId) { return [...this.executions].filter(e => e.project_id === projectId && e.status === 'COMPLETED').sort((a, b) => b.id - a.id)[0] || null; }
  // ---- deployments ----
  async currentDeployment(projectId) { return [...this.deployments].filter(d => d.project_id === projectId).sort((a, b) => b.id - a.id)[0] || null; }
  async deploymentById(id) { const d = this.deployments.find(x => x.id === id); return d ? { ...d } : null; }
  async openDeployments() { return this.deployments.filter(d => OPEN.includes(d.status)).map(d => ({ ...d })); }
  async lastClosedAt() { const t = this.deployments.filter(d => !OPEN.includes(d.status)).map(d => d.updated_at).sort().pop(); return t || null; }
  async createDeployment({ projectId, userId, architecture, sourceExecutionId, expiresAt, maxActive, maxPerUser }) {
    const open = this.deployments.filter(d => OPEN.includes(d.status));
    const refusal = limitRefusal({ project: open.filter(d => d.project_id === projectId).length, all: open.length, user: open.filter(d => d.user_id === userId).length }, { maxActive, maxPerUser });
    if (refusal) return { ok: false, reason: refusal };
    const at = new Date(this.now()).toISOString();
    const d = { id: this.deployments.length + 1, project_id: projectId, user_id: userId, status: 'DEPLOYING', architecture, source_execution_id: sourceExecutionId, plan_hash: null, estimated_hourly_cost: null, confirmed_at: at, applied_at: null, expires_at: expiresAt, warned_at: null, destroyed_at: null, destroy_reason: null, last_error: null, created_at: at, updated_at: at };
    this.deployments.push(d);
    return { ok: true, deployment: { ...d } };
  }
  async updateDeployment(id, patch) {
    const d = this.deployments.find(x => x.id === id);
    for (const [k, v] of Object.entries(patch)) { if (!COLUMNS.includes(k)) throw new Error(`unknown column ${k}`); d[k] = v; }
    d.updated_at = new Date(this.now()).toISOString();
  }
  // ---- single-use links ----
  async createLinkToken(f) { const id = this.links.length + 1; this.links.push({ ...f, id, usedAt: null }); return id; }
  async setLinkTokenHash(id, tokenHash) { this.links[id - 1].tokenHash = tokenHash; }
  async getLinkToken(id) { const r = this.links[id - 1]; return r ? { ...r } : null; }
  async useLinkToken(id) {
    const r = this.links[id - 1];
    if (!r || r.usedAt || Date.parse(r.expiresAt) <= this.now()) return false;
    r.usedAt = new Date(this.now()).toISOString();
    return true;
  }
  // ---- notifications (dedupe + rate limit) ----
  async notificationCount(recipientKey, since) { return this.notifications.filter(n => n.recipientKey === recipientKey && n.status !== 'FAILED' && n.at >= since).length; }
  async reserveNotification({ dedupeKey, recipientKey, kind }) {
    if (this.notifications.some(n => n.dedupeKey === dedupeKey)) return false;
    this.notifications.push({ dedupeKey, recipientKey, kind, status: 'RESERVED', at: new Date() });
    return true;
  }
  async finishNotification(dedupeKey, status) {
    const n = this.notifications.find(x => x.dedupeKey === dedupeKey);
    if (!n) return;
    if (status === 'FAILED') this.notifications.splice(this.notifications.indexOf(n), 1); // a failed send may be retried
    else n.status = status;
  }
}

const linkRow = r => r && { id: r.id, userId: r.user_id, projectId: r.project_id, action: r.action, bindingHash: r.binding_hash, tokenHash: r.token_hash, expiresAt: r.expires_at, usedAt: r.used_at };

class PgStore {
  constructor(pool) { this.pool = pool; }
  async projectById(id) { return (await this.pool.query('SELECT id,user_id,name,repo_url,github_token,promote_target,promote_approval FROM projects WHERE id=$1', [id])).rows[0] || null; }
  async userEmail(userId) { return (await this.pool.query('SELECT email FROM users WHERE id=$1', [userId])).rows[0]?.email || null; }
  async latestExecution(projectId) { return (await this.pool.query(`SELECT ${RUN} FROM pipeline_executions WHERE project_id=$1 ORDER BY id DESC LIMIT 1`, [projectId])).rows[0] || null; }
  async executionById(id) { return (await this.pool.query(`SELECT ${RUN} FROM pipeline_executions WHERE id=$1`, [id])).rows[0] || null; }
  async latestPassingRun(projectId) {
    return (await this.pool.query(`SELECT ${RUN.split(',').map(c => `e.${c}`).join(',')}, d.image_tag FROM pipeline_executions e
      LEFT JOIN LATERAL (SELECT image_tag FROM deployment_history h WHERE h.pipeline_execution_id=e.id AND h.status='SUCCESS' ORDER BY h.id DESC LIMIT 1) d ON TRUE
      WHERE e.project_id=$1 AND e.status='COMPLETED' ORDER BY e.id DESC LIMIT 1`, [projectId])).rows[0] || null;
  }
  async currentDeployment(projectId) { return (await this.pool.query('SELECT * FROM auto_deployments WHERE project_id=$1 ORDER BY id DESC LIMIT 1', [projectId])).rows[0] || null; }
  async deploymentById(id) { return (await this.pool.query('SELECT * FROM auto_deployments WHERE id=$1', [id])).rows[0] || null; }
  async openDeployments() { return (await this.pool.query('SELECT * FROM auto_deployments WHERE status = ANY($1) ORDER BY expires_at', [OPEN])).rows; }
  async lastClosedAt() { return (await this.pool.query('SELECT max(updated_at) AS t FROM auto_deployments WHERE NOT (status = ANY($1))', [OPEN])).rows[0]?.t || null; }
  // Limits are checked and the row inserted under one transaction-scoped advisory lock, so two confirmations cannot
  // both pass the "one active deployment" check.
  async createDeployment({ projectId, userId, architecture, sourceExecutionId, expiresAt, maxActive, maxPerUser }) {
    const c = await this.pool.connect();
    try {
      await c.query('BEGIN');
      await c.query("SELECT pg_advisory_xact_lock(hashtext('cloudsentinel-auto-deploy'))");
      const n = (await c.query('SELECT count(*) FILTER (WHERE project_id=$1)::int AS project, count(*)::int AS "all", count(*) FILTER (WHERE user_id=$2)::int AS "user" FROM auto_deployments WHERE status = ANY($3)', [projectId, userId, OPEN])).rows[0];
      const refusal = limitRefusal(n, { maxActive, maxPerUser });
      if (refusal) { await c.query('ROLLBACK'); return { ok: false, reason: refusal }; }
      const d = (await c.query("INSERT INTO auto_deployments (project_id,user_id,status,architecture,source_execution_id,expires_at,confirmed_at) VALUES ($1,$2,'DEPLOYING',$3,$4,$5,NOW()) RETURNING *", [projectId, userId, architecture, sourceExecutionId, expiresAt])).rows[0];
      await c.query('COMMIT');
      return { ok: true, deployment: d };
    } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
  }
  async updateDeployment(id, patch) {
    const keys = Object.keys(patch);
    for (const k of keys) if (!COLUMNS.includes(k)) throw new Error(`unknown column ${k}`);
    await this.pool.query(`UPDATE auto_deployments SET ${keys.map((k, i) => `${k}=$${i + 2}`).join(', ')}, updated_at=NOW() WHERE id=$1`, [id, ...keys.map(k => patch[k])]);
  }
  async createLinkToken({ userId, projectId, action, bindingHash, expiresAt }) {
    const r = await this.pool.query('INSERT INTO auto_deploy_links (user_id,project_id,action,binding_hash,expires_at) VALUES ($1,$2,$3,$4,$5) RETURNING id', [userId, projectId, action, bindingHash, expiresAt]);
    return r.rows[0].id;
  }
  async setLinkTokenHash(id, tokenHash) { await this.pool.query('UPDATE auto_deploy_links SET token_hash=$2 WHERE id=$1 AND token_hash IS NULL', [id, tokenHash]); }
  async getLinkToken(id) { return linkRow((await this.pool.query('SELECT * FROM auto_deploy_links WHERE id=$1', [id])).rows[0]); }
  async useLinkToken(id) {
    const r = await this.pool.query('UPDATE auto_deploy_links SET used_at=NOW() WHERE id=$1 AND used_at IS NULL AND expires_at>NOW() RETURNING id', [id]);
    return r.rows.length === 1;
  }
  async notificationCount(recipientKey, since) {
    const r = await this.pool.query("SELECT count(*)::int AS n FROM auto_deploy_notifications WHERE recipient_key=$1 AND created_at>=$2 AND status<>'FAILED'", [recipientKey, since]);
    return r.rows[0].n;
  }
  async reserveNotification({ dedupeKey, recipientKey, kind }) {
    const r = await this.pool.query("INSERT INTO auto_deploy_notifications (dedupe_key,recipient_key,kind,status) VALUES ($1,$2,$3,'RESERVED') ON CONFLICT (dedupe_key) DO NOTHING RETURNING id", [dedupeKey, recipientKey, kind]);
    return r.rows.length === 1;
  }
  async finishNotification(dedupeKey, status) {
    if (status === 'FAILED') await this.pool.query('DELETE FROM auto_deploy_notifications WHERE dedupe_key=$1', [dedupeKey]);
    else await this.pool.query('UPDATE auto_deploy_notifications SET status=$2, sent_at=NOW() WHERE dedupe_key=$1', [dedupeKey, status]);
  }
}

module.exports = { MemoryStore, PgStore, OPEN, limitRefusal };
