'use strict';
// Dashboard summary (Module 12 FE-2): every project of the signed-in user with its latest run, open findings by
// severity, and current automatic deployment (status, live URL or "pending", health, auto-destroy time), plus the
// newest runs across projects. One request instead of two per project. Owner only (user_id = the caller).
const OPEN = ['DEPLOYING', 'ACTIVE', 'DESTROYING', 'DESTROY_FAILED'];
const SAFE_URL = /^https?:\/\/[a-z0-9.-]{4,253}(:[0-9]{1,5})?\/?$/;
const iso = v => (v instanceof Date ? v.toISOString() : v ?? null);
const optional = async (pool, sql, params) => {
  try { return { ok: true, rows: (await pool.query(sql, params)).rows }; }
  catch (e) { if (e?.code === '42P01' || e?.code === '42703') return { ok: false, rows: [] }; throw e; }
};
const run = r => r && { id: r.id, status: r.status, triggeredBy: r.triggered_by || null, startedAt: iso(r.started_at), completedAt: iso(r.completed_at),
  stagesCompleted: String(r.stages_completed || '').split(',').map(s => s.trim()).filter(s => s && s !== 'Deploy'), failureReason: r.failure_reason ? String(r.failure_reason).slice(0, 300) : null };

async function summary(pool, userId, { now = new Date() } = {}) {
  const projects = (await pool.query('SELECT id, name, created_at FROM projects WHERE user_id = $1 ORDER BY created_at DESC', [userId])).rows;
  const ids = projects.map(p => p.id);
  if (!ids.length) return { generatedAt: now.toISOString(), projects: [], latestRuns: [] };
  const [latest, recent, findings, deployments] = await Promise.all([
    pool.query('SELECT DISTINCT ON (project_id) id, project_id, status, triggered_by, started_at, completed_at, stages_completed, failure_reason FROM pipeline_executions WHERE project_id = ANY($1::int[]) ORDER BY project_id, started_at DESC, id DESC', [ids]),
    pool.query('SELECT id, project_id, status, triggered_by, started_at, completed_at, stages_completed, failure_reason FROM pipeline_executions WHERE project_id = ANY($1::int[]) ORDER BY started_at DESC, id DESC LIMIT 8', [ids]),
    optional(pool, "SELECT project_id, severity, COUNT(*)::int AS n FROM governance_findings WHERE project_id = ANY($1::int[]) AND status = 'OPEN' AND source <> 'THREAT_MODEL' GROUP BY project_id, severity", [ids]),
    optional(pool, 'SELECT DISTINCT ON (project_id) project_id, status, live_url, expires_at, health_status, health_checked_at, shared_env FROM auto_deployments WHERE project_id = ANY($1::int[]) ORDER BY project_id, id DESC', [ids]),
  ]);
  const byId = (rows, key = 'project_id') => new Map(rows.map(r => [r[key], r]));
  const latestBy = byId(latest.rows), deployBy = byId(deployments.rows);
  const open = new Map();
  for (const f of findings.rows) {
    const c = open.get(f.project_id) || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, total: 0 };
    const k = f.severity === 'UNKNOWN' ? 'INFO' : f.severity;
    c[k] = (c[k] || 0) + f.n; c.total += f.n; open.set(f.project_id, c);
  }
  const names = new Map(projects.map(p => [p.id, p.name]));
  return {
    generatedAt: now.toISOString(),
    findingsAvailable: findings.ok, deploymentsAvailable: deployments.ok,
    projects: projects.map(p => {
      const d = deployBy.get(p.id), active = d?.status === 'ACTIVE', url = SAFE_URL.test(String(d?.live_url || '')) ? d.live_url : null;
      return { id: p.id, name: p.name, latestRun: run(latestBy.get(p.id)) || null,
        openFindings: findings.ok ? open.get(p.id) || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, total: 0 } : null,
        deployment: !deployments.ok ? null : d ? { status: d.status, open: OPEN.includes(d.status), liveUrl: url, liveUrlStatus: url ? 'ready' : active ? 'pending' : null,
          health: active || d.health_status ? { status: d.health_status || 'pending', checkedAt: iso(d.health_checked_at) } : null, expiresAt: iso(d.expires_at), sharedEnv: d.shared_env || null } : { status: 'NONE', open: false } };
    }),
    latestRuns: recent.rows.map(r => ({ projectId: r.project_id, projectName: names.get(r.project_id), ...run(r) })),
  };
}

module.exports = { summary };
