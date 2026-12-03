"use strict";
// Module 3 API (FE-6, FE-7, FR-10.x, FR-11.x). Auth required; every route is owner-only like the other project routes.
//   GET  /summary                         latest model summary per project (dashboard card)
//   GET  /:projectId/latest               model, attack surface, summary, threats (filters: severity, stride, status, component)
//   GET  /:projectId/threats/:threatId    one threat with linked findings and evidence
//   GET  /:projectId/history              past models with summary counts
//   GET  /:projectId/report.pdf           PDF report
//   POST /:projectId/run                  run the threat model now (clones the repository like the pipeline)
const express = require("express");
const pool = require("../db");
const auth = require("../middleware/auth");
const store = require("../services/threatModel/store");
const router = express.Router();
router.use(auth);

const running = new Set();
const id = (v) => (/^\d{1,9}$/.test(String(v ?? "")) && Number(v) > 0 ? Number(v) : null);
function wrap(fn) {
  return async (req, res) => {
    try { await fn(req, res); }
    catch (e) {
      if (store.missingSchema(e)) return res.status(503).json({ error: store.MIGRATION_HINT });
      if (e.status) return res.status(e.status).json({ error: e.message });
      console.error("[threat-model]", e.message);
      res.status(500).json({ error: "Threat model request failed" });
    }
  };
}
async function owned(req, res) {
  const projectId = id(req.params.projectId);
  if (!projectId) { res.status(400).json({ error: "Invalid project id" }); return null; }
  const p = (await pool.query("SELECT id, name, repo_url FROM projects WHERE id=$1 AND user_id=$2", [projectId, req.user.id])).rows[0];
  if (!p) { res.status(404).json({ error: "Project not found" }); return null; }
  return p;
}

router.get("/summary", wrap(async (req, res) => {
  const only = req.query.project ? id(req.query.project) : null;
  if (req.query.project && !only) return res.status(400).json({ error: "Invalid project id" });
  const rows = (await pool.query(`SELECT DISTINCT ON (tm.project_id) tm.id, tm.project_id, p.name, tm.architecture, tm.summary_json, tm.threat_count, tm.created_at, tm.pipeline_execution_id
    FROM threat_models tm JOIN projects p ON p.id=tm.project_id WHERE p.user_id=$1 AND tm.status='COMPLETED' ${only ? "AND p.id=$2" : ""}
    ORDER BY tm.project_id, tm.created_at DESC, tm.id DESC`, only ? [req.user.id, only] : [req.user.id])).rows;
  const projects = rows.map((r) => ({ projectId: r.project_id, name: r.name, modelId: r.id, executionId: r.pipeline_execution_id, architecture: r.architecture, createdAt: r.created_at,
    total: r.threat_count, bySeverity: r.summary_json?.bySeverity || {}, byStatus: r.summary_json?.byStatus || {} }));
  const totals = { total: 0, bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, byStatus: { CONFIRMED: 0, MITIGATED: 0, NOT_COVERED: 0, PENDING: 0 } };
  for (const p of projects) {
    totals.total += Number(p.total || 0);
    for (const k of Object.keys(totals.bySeverity)) totals.bySeverity[k] += Number(p.bySeverity[k] || 0);
    for (const k of Object.keys(totals.byStatus)) totals.byStatus[k] += Number(p.byStatus[k] || 0);
  }
  res.json({ projects, totals });
}));

router.get("/:projectId/latest", wrap(async (req, res) => {
  const p = await owned(req, res); if (!p) return;
  const filters = store.filtersFrom(req.query);
  res.json({ project: { id: p.id, name: p.name }, filters, running: running.has(p.id), ...(await store.latest(pool, p.id, filters)) });
}));

router.get("/:projectId/threats/:threatId", wrap(async (req, res) => {
  const p = await owned(req, res); if (!p) return;
  const threatId = id(req.params.threatId);
  if (!threatId) return res.status(400).json({ error: "Invalid threat id" });
  const t = await store.detail(pool, p.id, threatId);
  if (!t) return res.status(404).json({ error: "Threat not found" });
  res.json({ threat: t });
}));

router.get("/:projectId/history", wrap(async (req, res) => {
  const p = await owned(req, res); if (!p) return;
  res.json({ history: await store.history(pool, p.id) });
}));

router.get("/:projectId/report.pdf", wrap(async (req, res) => {
  const p = await owned(req, res); if (!p) return;
  const latest = await store.latest(pool, p.id, {});
  if (!latest.model) return res.status(404).json({ error: "No threat model for this project yet. Run the threat model first." });
  const buffer = await require("../services/threatModel/report").pdf({ project: p, latest });
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="cloudsentinel-threat-model-p${p.id}-m${latest.model.id}.pdf"`);
  res.setHeader("Cache-Control", "no-store");
  res.end(buffer);
}));

router.post("/:projectId/run", wrap(async (req, res) => {
  const p = await owned(req, res); if (!p) return;
  if (running.has(p.id)) return res.status(409).json({ error: "A threat model is already running for this project." });
  running.add(p.id);
  try {
    const result = await store.run(pool, { projectId: p.id, userId: req.user.id, trigger: "manual" });
    if (result.status !== "COMPLETED") return res.status(result.error === store.MIGRATION_HINT ? 503 : 422).json({ error: result.error, status: result.status, id: result.id });
    res.status(201).json(result);
  } finally { running.delete(p.id); }
}));

module.exports = router;
