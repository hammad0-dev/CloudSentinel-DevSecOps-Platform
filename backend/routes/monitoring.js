// Module 11 FE-3/FE-5: alert workflow, live stream, log search and incident context.
const express = require("express");
const pool = require("../db");
const auth = require("../middleware/auth");
const alerts = require("../services/alertStore");
const loki = require("../services/lokiQuery");

const CONTEXT_MS = 5 * 60 * 1000;
const RULE_EVENTS = { failed_login_burst: "auth_login_failed", webhook_signature_burst: "webhook_signature_invalid" };

function isAdmin(user) {
  const admins = String(process.env.MONITORING_ADMIN_EMAILS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return !!user?.email && admins.includes(String(user.email).toLowerCase());
}

// null = all alerts/logs (platform admin); otherwise the caller's own project ids.
async function projectScope(db, user) {
  if (isAdmin(user)) return null;
  const res = await db.query("SELECT id FROM projects WHERE user_id = $1", [user.id]);
  return res.rows.map((r) => r.id);
}

function sendError(res, err) {
  const status = err.status && err.status < 600 ? err.status : 500;
  return res.status(status).json({ error: status === 500 ? "Monitoring request failed" : err.message });
}

function contextQuery(alert, scope) {
  const d = alert.details || {};
  if (alert.project_id && (!scope || scope.includes(alert.project_id))) {
    if (alert.source === "k8s" && d.namespace) return { source: "k8s", labels: { namespace: d.namespace, pod: d.pod } };
    return { source: "backend", projectIds: [alert.project_id] };
  }
  if (scope) return null; // non-admins only see project-linked logs
  if (alert.source === "k8s") return { source: "k8s", labels: { namespace: d.namespace, pod: d.pod } };
  if (alert.source === "kyverno") return { source: "kyverno" };
  return { source: "backend", q: RULE_EVENTS[alert.rule] };
}

async function defaultLokiStatus({ env = process.env, http = require("axios") } = {}) {
  const base = env.LOKI_URL;
  if (!base) return { status: "not_configured", text: "Log storage (Loki) is not configured on this server, so no logs can be shown." };
  try { const r = await http.get(base.replace(/\/$/, "") + "/ready", { timeout: 3000, validateStatus: () => true }); return r.status === 200 ? { status: "reachable", text: "Loki is reachable." } : { status: "unreachable", text: `Loki answered ${r.status}; it may still be starting.` }; }
  catch { return { status: "unreachable", text: "Loki is not reachable from the backend. Logs and log-based alerts are unavailable until it is." }; }
}

function create({ db = pool, logs = loki.queryLogs, bus = alerts.alertBus, audit = (e) => require("../services/securityLog").logEvent(e), logPollMs = 3000, lokiStatus = defaultLokiStatus } = {}) {
  const router = express.Router();
  router.use(auth);

  router.get("/alerts", async (req, res) => {
    try {
      const { status, severity, source, projectId, from, to, limit } = req.query;
      const rows = await alerts.listAlerts(db, { status, severity, source, projectId, from, to, limit, projectScope: await projectScope(db, req.user) });
      res.json({ alerts: rows });
    } catch (err) { sendError(res, err); }
  });

  router.patch("/alerts/:id", async (req, res) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: "Invalid alert id" });
      const alert = await alerts.transitionAlert(db, id,
        { status: String(req.body?.status || "").toUpperCase(), note: req.body?.note, actor: req.user.email || `user:${req.user.id}` },
        { projectScope: await projectScope(db, req.user) });
      // Audit trail (FR-19.5): who changed the alert, never the note text.
      audit({ event: alert.status === "ACKNOWLEDGED" ? "alert_acknowledged" : "alert_resolved", projectId: alert.project_id, userId: req.user.id,
        detail: { alertId: alert.id, rule: alert.rule, severity: alert.severity, status: alert.status, by: req.user.email || `user:${req.user.id}` } });
      res.json({ alert });
    } catch (err) { sendError(res, err); }
  });

  router.get("/alerts/:id/context", async (req, res) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: "Invalid alert id" });
      const scope = await projectScope(db, req.user);
      const alert = await alerts.getAlert(db, id, { projectScope: scope });
      const created = new Date(alert.created_at).getTime();
      const first = Date.parse(alert.details?.firstSeen) || created;
      const range = { from: Math.max(Math.min(first, created) - CONTEXT_MS, created - loki.MAX_RANGE_MS + CONTEXT_MS), to: created + CONTEXT_MS, limit: 200 };

      let logResult = { lines: [], query: null, error: null };
      const q = contextQuery(alert, scope);
      if (q) {
        try {
          const r = await logs({ ...q, from: String(range.from), to: String(range.to), limit: range.limit });
          logResult = { lines: r.lines, query: r.query, error: null };
        } catch (err) { logResult.error = err.status === 503 ? err.message : "Log backend unavailable"; }
      }

      let execution = null;
      const execId = Number(alert.details?.pipelineExecutionId);
      if (Number.isInteger(execId) && execId > 0) {
        execution = (await db.query("SELECT * FROM pipeline_executions WHERE id = $1 AND project_id IS NOT DISTINCT FROM $2", [execId, alert.project_id])).rows[0] || null;
      } else if (alert.project_id) {
        execution = (await db.query(
          "SELECT * FROM pipeline_executions WHERE project_id = $1 AND started_at <= $2 ORDER BY started_at DESC LIMIT 1",
          [alert.project_id, new Date(range.to).toISOString()])).rows[0] || null;
      }
      res.json({ alert, window: { from: new Date(range.from).toISOString(), to: new Date(range.to).toISOString() }, logs: logResult, execution });
    } catch (err) { sendError(res, err); }
  });

  router.get("/logs", async (req, res) => {
    try {
      const scope = await projectScope(db, req.user);
      const { q, from, to, limit } = req.query;
      let source = req.query.source || undefined;
      // Optional project selector (Monitoring page): narrows to one of the caller's projects.
      let projectIds = scope;
      if (req.query.projectId !== undefined && req.query.projectId !== "") {
        const id = Number(req.query.projectId);
        if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid projectId" });
        if (scope && !scope.includes(id)) return res.status(404).json({ error: "Project not found" });
        projectIds = [id];
      }
      if (projectIds && !source) source = "backend";
      const result = await logs({ source, q, from, to, limit, projectIds });
      res.json(result);
    } catch (err) {
      if (err.status === 400) return res.status(400).json({ error: err.message });
      if (err.status === 503) return res.status(503).json({ error: "Log storage (Loki) is not configured on this server" });
      res.status(502).json({ error: "Loki is not reachable" });
    }
  });

  // Loki status in plain words (never an environment variable name): reachable, unreachable or not configured.
  router.get("/logs/status", async (req, res) => {
    res.set("Cache-Control", "no-store");
    res.json(await lokiStatus());
  });

  // Live project logs as Server-Sent Events (FR-19.3). Same scoping as /logs: a non-admin sees only their own
  // projects (404 for another user's), kyverno logs are admin-only. The server polls Loki every logPollMs for lines
  // newer than the last one sent; the page falls back to polling /logs when the stream fails.
  router.get("/logs/stream", async (req, res) => {
    let params;
    try {
      const scope = await projectScope(db, req.user);
      let projectIds = scope;
      if (req.query.projectId !== undefined && req.query.projectId !== "") {
        const id = Number(req.query.projectId);
        if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid projectId" });
        if (scope && !scope.includes(id)) return res.status(404).json({ error: "Project not found" });
        projectIds = [id];
      }
      let source = req.query.source || undefined;
      if (projectIds && !source) source = "backend";
      params = { source, q: req.query.q || undefined, projectIds };
      // Validate once before streaming (bad source / query text answers 400, Loki down 503).
      await logs({ ...params, from: String(Date.now() - 1000), to: String(Date.now()), limit: 1 });
    } catch (err) {
      if (err.status === 400 || err.status === 503 || err.status === 404) return res.status(err.status).json({ error: err.message });
      return res.status(502).json({ error: "Log backend unavailable" });
    }
    res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders?.();
    res.write("retry: 5000\n\n");
    let since = Date.now() - Math.min(Math.max(Number(req.query.backfillMs) || 60000, 0), 15 * 60000);
    let sent = new Set(), closed = false, failing = false, busy = false;
    const tick = async () => {
      if (closed || busy) return;
      busy = true;
      const to = Date.now();
      try {
        const r = await logs({ ...params, from: String(since), to: String(to), limit: 300 });
        const fresh = (r.lines || []).filter((l) => !sent.has(`${l.ts}|${l.line}`));
        if (fresh.length && !closed) res.write(`event: logs\ndata: ${JSON.stringify({ lines: fresh })}\n\n`);
        sent = new Set([...[...sent].slice(-1000), ...fresh.map((l) => `${l.ts}|${l.line}`)]);
        since = to - 2000; // overlap; duplicates are dropped above
        if (failing && !closed) res.write(`event: status\ndata: ${JSON.stringify({ ok: true })}\n\n`);
        failing = false;
      } catch (err) {
        if (!failing && !closed) res.write(`event: status\ndata: ${JSON.stringify({ ok: false, error: err.status === 503 ? err.message : "Log backend unavailable" })}\n\n`);
        failing = true;
      } finally { busy = false; }
    };
    tick();
    const timer = setInterval(tick, logPollMs);
    const ping = setInterval(() => { if (!closed) res.write(": ping\n\n"); }, 25000);
    req.on("close", () => { closed = true; clearInterval(timer); clearInterval(ping); });
  });

  // SSE; the client reads it with fetch() so the JWT stays in the Authorization header.
  router.get("/stream", async (req, res) => {
    let scope;
    try { scope = await projectScope(db, req.user); } catch (err) { return sendError(res, err); }
    res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders?.();
    res.write("retry: 5000\n\n");
    const onAlert = ({ type, alert }) => {
      if (scope && !scope.includes(alert.project_id)) return;
      res.write(`event: alert\ndata: ${JSON.stringify({ type, alert })}\n\n`);
    };
    bus.on("alert", onAlert);
    const ping = setInterval(() => res.write(": ping\n\n"), 25000);
    req.on("close", () => { clearInterval(ping); bus.off("alert", onAlert); });
  });

  return router;
}

module.exports = create();
module.exports.create = create;
module.exports.isAdmin = isAdmin;
module.exports.defaultLokiStatus = defaultLokiStatus;
