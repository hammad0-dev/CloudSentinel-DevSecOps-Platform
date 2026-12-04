'use strict';
// Module 3 FE-6: threat models in PostgreSQL (migration 033), execution evidence for statuses, and the runner used by
// the pipeline stage and POST /api/threat-model/:projectId/run.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { normalize } = require('../governance/normalize');
const { RULES } = require('./rules');
const { applyStatuses, summarize, buildThreatModel, METHOD_VERSION } = require('./index');

const CLONE_DIR = () => path.resolve(process.env.CLONE_DIR || path.join(os.tmpdir(), 'cloudsentinel-scans'));
const SEVERITY_RANK = "CASE t.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END";
const MIGRATION_HINT = 'Threat model tables are missing. Apply migration 033: cd backend && npm run migrate:threat-model';
const missingSchema = e => e && (e.code === '42P01' || e.code === '42703');
const clip = (v, n = 500) => String(v ?? '').replace(/(https?:\/\/)[^/\s@]*@/gi, '$1***@').slice(0, n);

// ---- evidence of one execution ------------------------------------------------------------------------------------
// Which pipeline controls ran in the execution and the normalized findings they produced (governance contract).
const SCANS = [
  { control: 'ML_SAST', source: 'SAST', scan: "SELECT id,status FROM scan_history WHERE project_id=$1 AND pipeline_execution_id=$2 AND scan_type='SAST' ORDER BY id DESC LIMIT 1", detail: 'SELECT * FROM scan_results WHERE project_id=$1 AND scan_history_id=$2', ok: ['COMPLETED'] },
  { control: 'DEPENDENCY', source: 'DEPENDENCY', scan: 'SELECT id,status FROM dependency_scans WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1', detail: 'SELECT * FROM sbom_components WHERE project_id=$1 AND scan_id=$2', ok: ['COMPLETED'] },
  { control: 'IAC', source: 'IAC', scan: 'SELECT id,status FROM iac_scans WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1', detail: 'SELECT * FROM iac_findings WHERE project_id=$1 AND scan_id=$2', ok: ['COMPLETED'] },
  { control: 'IMAGE', source: 'IMAGE', scan: 'SELECT id,status,image_tag FROM image_scans WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1', detail: 'SELECT * FROM image_vulnerabilities WHERE project_id=$1 AND image_scan_id=$2', ok: ['COMPLETED', 'BLOCKED'] },
  { control: 'ML_DAST', source: 'DAST', scan: 'SELECT id,status,scan_mode FROM dast_scans WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1', detail: 'SELECT * FROM dast_findings WHERE project_id=$1 AND scan_id=$2', ok: ['COMPLETED'] },
];
async function loadExecutionEvidence(db, projectId, executionId) {
  if (!executionId) return null;
  const ran = {}, findings = [];
  for (const s of SCANS) {
    try {
      const scan = (await db.query(s.scan, [projectId, executionId])).rows[0];
      if (!scan || !s.ok.includes(scan.status)) continue;
      ran[s.control] = true;
      for (const row of (await db.query(s.detail, [projectId, scan.id])).rows.slice(0, 2000)) {
        const f = normalize(s.source, row, { project_id: projectId, scan_id: scan.id, resource: scan.image_tag, mode: scan.scan_mode, detailTable: s.detail.split(' ')[3] });
        if (f) findings.push(f);
      }
    } catch (e) { if (!missingSchema(e)) throw e; }
  }
  let kyverno = null;
  try {
    const d = (await db.query("SELECT to_jsonb(deployment_history)->'policy_validation' AS pv FROM deployment_history WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1", [projectId, executionId])).rows[0];
    const pv = typeof d?.pv === 'string' ? JSON.parse(d.pv) : d?.pv;
    if (pv && typeof pv === 'object') { kyverno = { ran: true, passed: pv.passed === true, violations: Array.isArray(pv.violations) ? pv.violations.slice(0, 20) : [] }; ran.KYVERNO = true; }
  } catch (e) { if (!missingSchema(e)) throw e; }
  return { executionId, ran, findings, kyverno };
}

// ---- persistence --------------------------------------------------------------------------------------------------
function threatRow(t) {
  return [t.ruleId, t.title, t.description, t.stride, t.elementType, t.componentId, t.componentName, t.impact, t.severity,
    t.likelihoodScore, t.impactScore, t.severityExplanation, t.mitigation.join('\n'), t.references, t.controls, t.status,
    JSON.stringify(t.linkedFindings || []), JSON.stringify(t.evidence || []), t.fingerprint];
}
async function save(db, { projectId, executionId = null, trigger = 'pipeline', result = null, status, error = null, statusExecutionId = null, durationMs = null }) {
  const client = db.connect ? await db.connect() : db;
  try {
    await client.query('BEGIN');
    const summary = result ? { ...result.summary, statusExecutionId, partial: result.partial, notes: result.notes, formula: result.formula, commit: result.commit || null, durationMs }
      : Number.isFinite(durationMs) ? { durationMs } : null;
    const model = (await client.query(`INSERT INTO threat_models (project_id, pipeline_execution_id, trigger, status, architecture, method, model_json, attack_surface_json, summary_json, threat_count, error)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id, created_at`,
      [projectId, executionId, trigger, status, result?.architecture || null, result ? METHOD_VERSION : null, result ? JSON.stringify(result.model) : null,
        result ? JSON.stringify(result.attackSurface) : null, summary ? JSON.stringify(summary) : null, result?.threats.length || 0, error ? clip(error) : null])).rows[0];
    for (const t of result?.threats || []) {
      await client.query(`INSERT INTO threats (threat_model_id, project_id, rule_id, title, description, stride, element_type, component_id, component_name, impact, severity,
        likelihood_score, impact_score, severity_explanation, mitigation, "references", controls, status, linked_findings, evidence, fingerprint)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb,$20::jsonb,$21)`, [model.id, projectId, ...threatRow(t)]);
    }
    await client.query('COMMIT');
    return model.id;
  } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; } finally { if (client !== db) client.release(); }
}

// Component directory of a threat (from the stored model) so file-located findings match the right component.
function dirOf(model, componentId) {
  const comps = model?.components || [], flows = model?.flows || [];
  const flow = flows.find(f => f.id === componentId);
  let c = comps.find(x => x.id === (flow ? flow.to : componentId));
  if (c?.runs) c = comps.find(x => x.id === c.runs) || c;
  return c?.dir || '';
}

// After the last stage of an execution: recompute statuses from that execution's findings.
async function updateStatuses(db, projectId, executionId) {
  const tmRow = (await db.query("SELECT id, model_json, summary_json FROM threat_models WHERE project_id=$1 AND pipeline_execution_id=$2 AND status='COMPLETED' ORDER BY id DESC LIMIT 1", [projectId, executionId])).rows[0];
  if (!tmRow) return null;
  const evidence = await loadExecutionEvidence(db, projectId, executionId);
  const rows = (await db.query('SELECT id, rule_id, component_id FROM threats WHERE threat_model_id=$1', [tmRow.id])).rows;
  const threats = rows.map(r => ({ id: r.id, ruleId: r.rule_id, componentId: r.component_id, componentDir: dirOf(tmRow.model_json, r.component_id) }));
  const updated = applyStatuses(threats, evidence);
  for (const t of updated) await db.query('UPDATE threats SET status=$1, linked_findings=$2::jsonb WHERE id=$3', [t.status, JSON.stringify(t.linkedFindings), t.id]);
  const statusRows = (await db.query('SELECT severity, stride, status FROM threats WHERE threat_model_id=$1', [tmRow.id])).rows;
  const summary = { ...(tmRow.summary_json || {}), ...summarize(statusRows), statusExecutionId: executionId, statusesUpdatedAt: new Date().toISOString() };
  await db.query('UPDATE threat_models SET summary_json=$1, updated_at=NOW() WHERE id=$2', [JSON.stringify(summary), tmRow.id]);
  return summary;
}

// ---- runner ---------------------------------------------------------------------------------------------------------
function cloneUrlFor(project) {
  const { resolveCloneUrl, isUsableGithubToken } = require('../gitHelper');
  const priv = typeof project.is_private === 'boolean' ? project.is_private : String(project.is_private || '').toLowerCase() === 'true';
  if (priv && !isUsableGithubToken(project.github_token)) throw Object.assign(new Error('Private repository requires a valid project GitHub token.'), { status: 400 });
  return resolveCloneUrl(priv ? project : { ...project, github_token: project.github_token || null });
}

// Clones the project (shallow, like the scan stages), builds the model and stores it. Never throws for an analysis
// failure: it stores a SKIPPED (pipeline) or FAILED (manual) row with the reason and returns it.
async function run(db, { projectId, userId, executionId = null, trigger = 'pipeline', deps = {} }) {
  const build = deps.build || buildThreatModel;
  const clone = deps.clone || require('../gitHelper').gitCloneAsync;
  const project = (await db.query('SELECT * FROM projects WHERE id=$1 AND user_id=$2', [projectId, userId])).rows[0];
  if (!project) throw Object.assign(new Error('Project not found'), { status: 404 });
  let dir = null;
  const started = Date.now();
  try {
    const root = CLONE_DIR();
    fs.mkdirSync(root, { recursive: true });
    dir = fs.mkdtempSync(path.join(root, `${projectId}-threat-`));
    await clone(cloneUrlFor(project), dir);
    const commit = (() => { try { const r = spawnSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8', timeout: 5000 }); return /^[a-f0-9]{40}$/.test(r.stdout.trim()) ? r.stdout.trim() : null; } catch { return null; } })();
    // A pipeline run starts PENDING (its controls run next); a manual run uses the latest execution's results.
    let statusExecutionId = null, evidence = null;
    if (trigger === 'manual') {
      statusExecutionId = (await db.query('SELECT id FROM pipeline_executions WHERE project_id=$1 ORDER BY started_at DESC NULLS LAST, id DESC LIMIT 1', [projectId])).rows[0]?.id || null;
      evidence = statusExecutionId ? await loadExecutionEvidence(db, projectId, statusExecutionId) : null;
    }
    const result = await build(dir, { projectId, repoUrl: true, evidence });
    result.commit = commit;
    const id = await save(db, { projectId, executionId, trigger, result, status: 'COMPLETED', statusExecutionId, durationMs: Date.now() - started });
    return { id, status: 'COMPLETED', summary: result.summary, architecture: result.architecture };
  } catch (e) {
    if (e.status === 404) throw e;
    if (missingSchema(e)) return { id: null, status: trigger === 'pipeline' ? 'SKIPPED' : 'FAILED', error: MIGRATION_HINT };
    const reason = `Threat model ${trigger === 'pipeline' ? 'skipped' : 'failed'}: ${clip(e.message || e, 300)}`;
    const id = await save(db, { projectId, executionId, trigger, status: trigger === 'pipeline' ? 'SKIPPED' : 'FAILED', error: reason, durationMs: Date.now() - started }).catch(() => null);
    return { id, status: trigger === 'pipeline' ? 'SKIPPED' : 'FAILED', error: reason };
  } finally {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---- reads ----------------------------------------------------------------------------------------------------------
const THREAT_COLUMNS = `t.id, t.threat_model_id, t.rule_id, t.title, t.description, t.stride, t.element_type, t.component_id, t.component_name, t.impact, t.severity,
  t.likelihood_score, t.impact_score, t.severity_explanation, t.mitigation, t."references", t.controls, t.status, t.linked_findings, t.evidence, t.fingerprint`;
function threatOut(r) {
  const rule = RULES.find(x => x.id === r.rule_id);
  return { id: r.id, threatModelId: r.threat_model_id, ruleId: r.rule_id, title: r.title, description: r.description, stride: r.stride, elementType: r.element_type,
    componentId: r.component_id, componentName: r.component_name, impact: r.impact, severity: r.severity, likelihoodScore: r.likelihood_score, impactScore: r.impact_score,
    score: r.likelihood_score * r.impact_score, severityExplanation: r.severity_explanation, mitigation: String(r.mitigation || '').split('\n').filter(Boolean),
    references: r.references || [], controls: r.controls || [], controlNames: (r.controls || []).map(c => require('./controls').CONTROLS[c]?.name || c),
    status: r.status, linkedFindings: r.linked_findings || [], evidence: r.evidence || [], fingerprint: r.fingerprint, routeBased: !!rule?.routeBased };
}
function modelOut(r) {
  if (!r) return null;
  return { id: r.id, projectId: r.project_id, executionId: r.pipeline_execution_id, trigger: r.trigger, status: r.status, architecture: r.architecture, method: r.method,
    model: r.model_json, attackSurface: r.attack_surface_json, summary: r.summary_json, threatCount: r.threat_count, error: r.error, createdAt: r.created_at, updatedAt: r.updated_at };
}
const FILTERS = { severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], stride: ['S', 'T', 'R', 'I', 'D', 'E'], status: ['CONFIRMED', 'MITIGATED', 'NOT_COVERED', 'PENDING'] };
function filtersFrom(q = {}) {
  const out = {};
  for (const [k, allowed] of Object.entries(FILTERS)) if (q[k] !== undefined && q[k] !== '') { const v = String(q[k]).toUpperCase(); if (!allowed.includes(v)) throw Object.assign(new Error(`Invalid ${k}`), { status: 400 }); out[k] = v; }
  if (q.component !== undefined && q.component !== '') { if (typeof q.component !== 'string' || q.component.length > 120) throw Object.assign(new Error('Invalid component'), { status: 400 }); out.component = q.component; }
  return out;
}
async function latest(db, projectId, filters = {}) {
  const m = (await db.query("SELECT * FROM threat_models WHERE project_id=$1 AND status IN ('COMPLETED','FAILED','SKIPPED') ORDER BY created_at DESC, id DESC LIMIT 1", [projectId])).rows[0];
  if (!m) return { model: null, lastCompleted: null, threats: [], total: 0 };
  // The page shows the latest completed model; a newer failed/skipped attempt is reported next to it.
  const done = m.status === 'COMPLETED' ? m : (await db.query("SELECT * FROM threat_models WHERE project_id=$1 AND status='COMPLETED' ORDER BY created_at DESC, id DESC LIMIT 1", [projectId])).rows[0] || null;
  if (!done) return { model: null, lastAttempt: modelOut(m), threats: [], total: 0 };
  const params = [done.id], where = ['t.threat_model_id=$1'];
  if (filters.severity) { params.push(filters.severity); where.push(`t.severity=$${params.length}`); }
  if (filters.status) { params.push(filters.status); where.push(`t.status=$${params.length}`); }
  if (filters.stride) { params.push(filters.stride); where.push(`$${params.length}=ANY(t.stride)`); }
  if (filters.component) { params.push(filters.component); where.push(`t.component_id=$${params.length}`); }
  const threats = (await db.query(`SELECT ${THREAT_COLUMNS} FROM threats t WHERE ${where.join(' AND ')} ORDER BY ${SEVERITY_RANK}, t.likelihood_score*t.impact_score DESC, t.rule_id, t.id`, params)).rows.map(threatOut);
  return { model: modelOut(done), lastAttempt: m.id !== done.id ? modelOut(m) : null, threats, total: Number(done.threat_count) };
}
async function detail(db, projectId, threatId) {
  const r = (await db.query(`SELECT ${THREAT_COLUMNS} FROM threats t WHERE t.id=$1 AND t.project_id=$2`, [threatId, projectId])).rows[0];
  if (!r) return null;
  const rule = RULES.find(x => x.id === r.rule_id);
  const m = (await db.query('SELECT id, pipeline_execution_id, created_at, model_json, summary_json FROM threat_models WHERE id=$1', [r.threat_model_id])).rows[0];
  const component = (m?.model_json?.components || []).find(c => c.id === r.component_id) || null;
  const flow = (m?.model_json?.flows || []).find(f => f.id === r.component_id) || null;
  return { ...threatOut(r), strideNames: r.stride.map(s => require('./stride').CATEGORIES[s]), exposure: null,
    rule: rule ? { id: rule.id, appliesTo: rule.appliesTo, impactClass: rule.impact, match: { cwes: rule.match?.cwes || [], identity: rule.match?.identity ? String(rule.match.identity) : null, kyverno: rule.match?.kyverno ? String(rule.match.kyverno) : null } } : null,
    component: component ? { id: component.id, name: component.name, kind: component.kind, type: component.type, boundary: component.boundary, stack: component.stack, framework: component.framework, port: component.port, public: component.public } : null,
    flow, model: { id: m?.id, executionId: m?.pipeline_execution_id, createdAt: m?.created_at, statusExecutionId: m?.summary_json?.statusExecutionId || null } };
}
async function history(db, projectId, limit = 20) {
  return (await db.query(`SELECT tm.id, tm.pipeline_execution_id, tm.trigger, tm.status, tm.architecture, tm.threat_count, tm.summary_json, tm.error, tm.created_at
    FROM threat_models tm WHERE tm.project_id=$1 ORDER BY tm.created_at DESC, tm.id DESC LIMIT $2`, [projectId, limit])).rows.map(r => ({
    id: r.id, executionId: r.pipeline_execution_id, trigger: r.trigger, status: r.status, architecture: r.architecture, threatCount: r.threat_count,
    summary: r.summary_json ? { bySeverity: r.summary_json.bySeverity, byStatus: r.summary_json.byStatus, byStride: r.summary_json.byStride } : null, error: r.error, createdAt: r.created_at }));
}
async function forExecution(db, projectId, executionId) {
  try { return (await db.query('SELECT id, status, error, threat_count, summary_json, created_at, updated_at FROM threat_models WHERE project_id=$1 AND pipeline_execution_id=$2 ORDER BY id DESC LIMIT 1', [projectId, executionId])).rows[0] || null; }
  catch (e) { if (missingSchema(e)) return null; throw e; }
}

module.exports = { loadExecutionEvidence, save, updateStatuses, run, latest, detail, history, forExecution, filtersFrom, dirOf, MIGRATION_HINT, missingSchema };
