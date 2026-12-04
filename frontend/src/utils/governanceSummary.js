// Normalizes GET /api/governance/summary for the governance dashboard, so a missing or partial field shows the
// page's normal empty state ("No observations available for this selection.", "Not assessed", "Not reported")
// instead of crashing the page. Nothing is invented: missing counts stay null, missing lists become empty.
const list = (v) => (Array.isArray(v) ? v : []);
const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : null);
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function normalizeGovernanceSummary(data) {
  const s = obj(data) || {};
  const score = obj(s.score) || {};
  const compliance = obj(s.compliance);
  return {
    ...s,
    total: num(s.total),
    bySeverity: list(s.bySeverity),
    byProject: list(s.byProject),
    bySource: list(s.bySource),
    byStatus: list(s.byStatus),
    trend: list(s.trend),
    trendLabel: typeof s.trendLabel === "string" && s.trendLabel ? s.trendLabel : "Findings over time",
    priority: list(s.priority),
    recentScans: list(s.recentScans),
    score: {
      ...score,
      value: num(score.value),
      assessedSlots: num(score.assessedSlots) ?? 0,
      totalSlots: num(score.totalSlots) ?? 0,
    },
    // compliance keeps its original shape when present; when missing, its charts get no data and show the empty state.
    compliance: {
      ...(compliance || {}),
      available: Boolean(compliance),
      version: (compliance && typeof compliance.version === "string" && compliance.version) || "OWASP Top 10",
      owasp: list(compliance?.owasp),
      cisSummary: obj(compliance?.cisSummary) || {},
    },
  };
}
