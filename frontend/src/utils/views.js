// View helpers shared by the redesigned pages. Pure functions over real API responses (unit-tested in
// views.test.js). A value the API does not report stays null so the page can say so; nothing is estimated.

// governance summary bySeverity [{ name, value }] -> { CRITICAL, HIGH, MEDIUM, LOW, INFO }
export function severityCounts(bySeverity) {
  const out = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const row of bySeverity || []) {
    const k = String(row?.name || "").toUpperCase();
    const key = k === "UNKNOWN" || k === "INFORMATIONAL" ? "INFO" : k;
    if (key in out) out[key] += Number(row.value) || 0;
  }
  return out;
}

export function scoreTone(score) {
  if (score === null || score === undefined) return "muted";
  return score >= 80 ? "ok" : score >= 60 ? "warn" : "bad";
}

// pipeline_executions.status -> { label, tone }
const RUN = {
  COMPLETED: ["Passed", "ok"], STAGE_FAILED: ["Failed", "bad"], ERROR: ["Error", "bad"], NEEDS_FIX: ["Needs fix", "warn"],
  RUNNING: ["Running", "run"], TRIGGERED: ["Queued", "run"], CANCELLED: ["Cancelled", "muted"],
};
export function runStatus(status) {
  const [label, tone] = RUN[String(status || "").toUpperCase()] || [status ? String(status) : "No runs yet", "muted"];
  return { label, tone };
}

// GET /auto-deploy/:id/status -> what the dashboard and Cloud page show about the deployment.
// status: null = request failed; { hidden: true } = auto deploy is off on this backend (404).
const DEPLOY = {
  DEPLOYING: ["Deploying", "run"], ACTIVE: ["Running on EKS", "ok"], DESTROYING: ["Destroying", "run"], DESTROYED: ["Destroyed", "muted"],
  DESTROY_FAILED: ["Destroy failed", "bad"], REFUSED: ["Refused", "bad"],
};
export function deploymentView(status) {
  if (!status) return { label: "Status unavailable", tone: "muted", liveUrl: null, liveText: null };
  if (status.hidden) return { label: "Auto deploy off", tone: "muted", liveUrl: null, liveText: null };
  const d = status.deployment;
  if (!d) return { label: "Not deployed", tone: "muted", liveUrl: null, liveText: null };
  const [label, tone] = DEPLOY[d.status] || [d.status ? String(d.status) : "Unknown", "muted"];
  const liveUrl = /^https?:\/\/[a-z0-9.-]{4,253}(:[0-9]{1,5})?\/?$/.test(String(d.liveUrl || "")) ? d.liveUrl : null;
  const liveText = liveUrl ? null : d.liveUrlStatus === "pending" ? "Live URL pending (waiting for the load balancer)" : null;
  const health = d.health ? { status: d.health.status, checkedAt: d.health.checkedAt || null } : null;
  return { label, tone, liveUrl, liveText, health, expiresAt: d.expiresAt || null, status: d.status, sharedEnv: status.sharedEnvironment?.status || null };
}

// GET /projects/summary -> the dashboard's project rows and latest runs (scoped to one project when selected).
export function boardRows(board, projectId = "") {
  if (!board) return { rows: [], runs: [] };
  const keep = (id) => !projectId || String(id) === String(projectId);
  const rows = (board.projects || []).filter((p) => keep(p.id)).map((p) => ({
    project: { id: p.id, name: p.name },
    pipelines: p.latestRun ? [{ id: p.latestRun.id, status: p.latestRun.status, started_at: p.latestRun.startedAt, triggered_by: p.latestRun.triggeredBy }] : [],
    openFindings: p.openFindings ?? null,
    deploy: deploymentView(p.deployment === null ? null : { deployment: p.deployment?.status === "NONE" ? null : p.deployment }),
  }));
  const runs = (board.latestRuns || []).filter((r) => keep(r.projectId)).map((r) => ({ project: { id: r.projectId, name: r.projectName }, run: { id: r.id, status: r.status, triggered_by: r.triggeredBy, started_at: r.startedAt } }));
  return { rows, runs };
}

// Latest runs across projects: [{ project, run }] newest first.
export function latestRuns(byProject, limit = 8) {
  return Object.entries(byProject || {})
    .flatMap(([, v]) => (v.pipelines || []).map((run) => ({ project: v.project, run })))
    .filter((x) => x.run?.started_at)
    .sort((a, b) => Date.parse(b.run.started_at) - Date.parse(a.run.started_at))
    .slice(0, limit);
}

// Execution report stages (GET /reports/.../executions/:id) -> the CI/CD timeline rows for
// SAST -> Dependency -> IaC -> DAST -> Promote. findings: counts from the report's scans; null when not run.
const RESULT = {
  PASSED: ["Passed", "ok"], FAILED: ["Failed", "bad"], BLOCKED: ["Blocked", "bad"], RUNNING: ["Running", "run"],
  NOT_RUN: ["Not run", "muted"], SKIPPED: ["Skipped", "muted"], NEEDS_FIX: ["Needs fix", "warn"], ERROR: ["Error", "bad"],
  COMPLETED: ["Completed", "info"], // Threat model: informational, never passes or blocks
};
const SCAN_TOTAL = {
  SAST: (s) => s?.total_issues, Dependency: (s) => sumSev(s), IaC: (s) => s?.total_findings, DAST: (s) => s?.total_findings,
};
function sumSev(s) {
  if (!s) return null;
  return ["critical", "high", "medium", "low", "unknown"].reduce((n, k) => n + (Number(s[k]) || 0), 0);
}
const SCAN_KEY = { SAST: "sast", Dependency: "dependency", IaC: "iac", DAST: "dast" };

export function stageRows(report, { pipeline, promote } = {}) {
  const stages = report?.stages || [];
  const rows = ["SAST", "Dependency", "IaC", "DAST"].map((name) => {
    const st = stages.find((s) => s.stage === name);
    const scan = report?.scans?.[SCAN_KEY[name]] || null;
    const [status, tone] = RESULT[String(st?.result || "").toUpperCase()] || (st?.result ? [st.result, "muted"] : pipeline?.status === "RUNNING" ? ["Pending", "muted"] : ["Not run", "muted"]);
    const total = scan ? SCAN_TOTAL[name](scan) : null;
    return { name, status, tone, durationMs: st?.durationMs ?? null, findings: total === undefined || total === null ? null : Number(total),
      critical: scan ? Number(scan.critical || 0) : null, high: scan ? Number(scan.high || 0) : null, testEnvironment: st?.testEnvironment || null };
  });
  // Threat model (Module 3) first, when the run has one: threats instead of findings, the skip reason as detail.
  const tm = stages.find((s) => s.stage === "Threat model");
  if (tm) {
    const [status, tone] = RESULT[String(tm.result || "").toUpperCase()] || [tm.result, "muted"];
    rows.unshift({ name: "Threat model", status, tone, durationMs: tm.durationMs ?? null, findings: tm.result === "COMPLETED" ? Number(tm.threats || 0) : null, critical: Number(tm.bySeverity?.CRITICAL || 0), detail: tm.result === "SKIPPED" && tm.reason ? String(tm.reason).slice(0, 200) : tm.result === "COMPLETED" ? `Not covered: ${Number(tm.byStatus?.NOT_COVERED || 0)}` : null });
  }
  const promoteStage = stages.find((s) => s.stage === "Promote");
  if (promote) rows.push({ name: "Promote", status: promote.status, tone: promoteTone(promote.raw), durationMs: promoteStage?.durationMs ?? null, findings: null, detail: promote.detail });
  return rows;
}
function promoteTone(raw) {
  return { PROMOTED: "ok", ALREADY_PROMOTED: "ok", FAILED: "bad", APPROVAL_REQUIRED: "warn", NEEDS_REVIEW: "warn" }[raw] || "muted";
}


// Secrets: hardcoded-secret findings from SAST / IaC (governance findings matching CWE-798 / CWE-259 or "secret").
export function hardcodedSecretFindings(lists) {
  const seen = new Map();
  for (const f of (lists || []).flat()) {
    if (!f || seen.has(f.id)) continue;
    if (!["SAST", "IAC"].includes(String(f.source || "").toUpperCase())) continue;
    const text = `${f.title || ""} ${f.identity || ""} ${JSON.stringify(f.references_json || [])}`;
    if (/CWE-(798|259|321|522)\b|hard-?coded|secret|password|(api|access)[ _-]?key|credential|private key|token/i.test(text)) seen.set(f.id, f);
  }
  return [...seen.values()];
}

// Secrets that need attention (expired, expiring soon, rotation overdue), most urgent first.
export function secretWarnings(secrets) {
  const rank = { EXPIRED: 0, EXPIRING_SOON: 1 };
  return (secrets || [])
    .filter((s) => s.expiry?.status === "EXPIRED" || s.expiry?.status === "EXPIRING_SOON" || s.rotation?.status === "OVERDUE")
    .sort((a, b) => (rank[a.expiry?.status] ?? 2) - (rank[b.expiry?.status] ?? 2))
    .map((s) => ({ key: `${s.namespace}/${s.name}`, name: s.name, text: s.expiry?.status === "EXPIRED" || s.expiry?.status === "EXPIRING_SOON" ? s.expiry.text : s.rotation.text, tone: s.expiry?.status === "EXPIRED" ? "bad" : "warn" }));
}


// Monitoring: newest-first merge of log lines (tail polling), dropping exact duplicates, capped.
export function mergeLogLines(prev, next, cap = 500) {
  const key = (l) => `${l.ts}|${l.line}`;
  const seen = new Set((prev || []).map(key));
  const fresh = (next || []).filter((l) => !seen.has(key(l)));
  return [...fresh, ...(prev || [])].sort((a, b) => String(b.ts).localeCompare(String(a.ts))).slice(0, cap);
}

// Monitoring: what the alert is about (affected component), from its stored details.
export function affectedComponent(alert) {
  const d = alert?.details || {};
  if (d.component) return String(d.component);
  if (d.namespace && d.pod) return `Pod ${d.namespace}/${d.pod}${d.container ? ` (container ${d.container})` : ""}`;
  if (d.namespace) return `Namespace ${d.namespace}`;
  if (d.secret || d.name) return `Secret ${d.namespace ? `${d.namespace}/` : ""}${d.secret || d.name}`;
  if (d.repositories?.length) return `Webhook (${d.repositories.join(", ")})`;
  if (d.account || d.ip) return `Sign-in (${d.account ? `account ${d.account}` : `IP ${d.ip}`})`;
  if (alert?.project_id) return `Project #${alert.project_id} pipeline`;
  return alert?.source ? `${alert.source}` : "Not reported";
}
