import { normalizeSeverity } from "./executionReport.js";

// Same rule as backend/services/findingDedup.js: one row per key, the most severe kept, duplicate_count merged.
const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4, INFORMATIONAL: 5, NONE: 6 };
export function dedupe(rows, keyOf) {
  const map = new Map();
  for (const r of rows || []) {
    const k = keyOf(r), prev = map.get(k), rank = (x) => RANK[normalizeSeverity(x.severity)] ?? 4;
    if (!prev) map.set(k, { ...r, duplicate_count: 1 });
    else map.set(k, { ...(rank(r) < rank(prev) ? r : prev), duplicate_count: prev.duplicate_count + 1 });
  }
  return [...map.values()];
}
export function totals(rows) {
  const t = { total: rows.length, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const r of rows) { const s = normalizeSeverity(r.severity).toLowerCase(); if (s in t && s !== "total") t[s]++; else t.unknown++; }
  return t;
}

export function getExecutionResultsLink(name, projectId, executionId) {
  const query = `?projectId=${encodeURIComponent(projectId)}&executionId=${encodeURIComponent(executionId)}`;
  const paths = { SAST: `/projects/${projectId}/sast`, "Dependency / SBOM": "/dependencies", IaC: "/iac", "Container image": `/projects/${projectId}/image`, DAST: `/projects/${projectId}/dast` };
  return paths[name] ? paths[name] + query : null;
}

export function executionScanData(report, kind) {
  const scan = report.scans?.[kind] || null;
  const findings = report.findings?.[kind] || [];
  if (kind === "sast") return {
    summary: { critical: scan?.critical || 0, major: scan?.high || 0, minor: scan?.medium || 0, total: scan?.total_issues || 0 },
    vulnerabilities: findings.map(f => ({ ...f, severity: ({ HIGH: "MAJOR", MEDIUM: "MINOR" })[normalizeSeverity(f.severity)] || f.severity })),
    lastScan: scan?.completed_at || scan?.started_at, lastScanStatus: scan?.status || null,
  };
  if (kind === "dependency") {
    // Clean packages (no known vulnerability) come back separately as inventory, not as findings.
    const vulnerable = dedupe(findings.filter(f => f.cve_id), f => `${f.cve_id}|${f.pkg_name}|${f.pkg_version}`);
    const packages = dedupe([...vulnerable, ...(report.inventory?.dependencyClean || []).map(p => ({ ...p, cve_id: null, severity: "NONE" }))], f => `${f.pkg_name}|${f.pkg_version}|${f.cve_id || ""}`);
    const licenses = new Map();
    packages.forEach(f => licenses.set(f.license || "Unknown", (licenses.get(f.license || "Unknown") || 0) + 1));
    return { latestScan: scan, resultsScanId: scan?.id || null, packages, vulnerable, licenses: [...licenses].map(([name, value]) => ({ name, value })),
      summary: { ...totals(vulnerable), packages: new Set(packages.map(p => `${p.pkg_name}|${p.pkg_version}`)).size, rawRecords: findings.filter(f => f.cve_id).length } };
  }
  if (kind === "iac") {
    const rows = dedupe(findings, f => `${f.misconfig_id}|${f.config_file}|${f.start_line ?? ""}`);
    return { latestScan: scan, resultsScanId: scan?.id || null, findings: rows, summary: { ...totals(rows), rawRecords: findings.length } };
  }
  return { latestScan: scan, findings, summary: { ...scan, total: scan?.total_findings || 0 }, target_url: scan?.target_url || "" };
}

// Historical links always read the execution's saved evidence, never the latest scan.
export function executionResultsApi(api, projectId, executionId) {
  if (!executionId) return api;
  return { ...api, get: async (url, options) => {
    const match = url.match(/^\/(sast|dependencies|iac|dast)\/\d+$/);
    if (!match) return api.get(url, options);
    const response = await api.get(`/reports/projects/${projectId}/executions/${executionId}`);
    return { ...response, data: executionScanData(response.data, match[1] === "dependencies" ? "dependency" : match[1]) };
  } };
}

// Container image results page: the image scan and its vulnerabilities saved with one execution.
export function imageScanView(report) {
  const scan = report?.scans?.image || null, items = report?.findings?.image || [];
  const rule = (report?.gateRules?.rules || []).find(r => r.stage === "Container image") || null;
  const bySeverity = {};
  for (const v of items) { const s = normalizeSeverity(v.severity); bySeverity[s] = (bySeverity[s] || 0) + 1; }
  const fixable = items.filter(v => v.fixed_version && String(v.fixed_version).trim()).length;
  const stage = (report?.stages || []).find(s => s.stage === "Container image") || null;
  return { scan, items, rule, bySeverity, fixable, result: stage?.result || null, imageTag: scan?.image_tag || report?.deployment?.image_tag || null };
}
