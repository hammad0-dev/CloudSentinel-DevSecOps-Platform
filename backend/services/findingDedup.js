'use strict';
// One row per finding on the Dependency and IaC pages, and totals computed from exactly those rows.
// Dependency: CVE + package + version. IaC: misconfiguration id + file + line. The most severe duplicate is kept and
// duplicate_count says how many raw scanner records it stands for (Trivy reports the same CVE once per lockfile /
// target, and the same misconfiguration once per rendered resource).
const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4, INFO: 5, INFORMATIONAL: 5 };
const rank = s => RANK[String(s || 'UNKNOWN').toUpperCase()] ?? 4;

function dedupe(rows, keyOf) {
  const map = new Map();
  for (const r of rows || []) {
    const k = keyOf(r);
    const prev = map.get(k);
    if (!prev) map.set(k, { ...r, duplicate_count: 1 });
    else {
      const keep = rank(r.severity) < rank(prev.severity) ? { ...r } : prev;
      keep.duplicate_count = prev.duplicate_count + 1;
      map.set(k, keep);
    }
  }
  return [...map.values()].sort((a, b) => rank(a.severity) - rank(b.severity));
}

const dependencyKey = r => `${r.cve_id}|${r.pkg_name}|${r.pkg_version}`;
const packageKey = r => `${r.pkg_name}|${r.pkg_version}|${r.pkg_type || ''}`;
const iacKey = r => `${r.misconfig_id}|${r.config_file}|${r.start_line ?? ''}`;

function totals(rows) {
  const t = { total: rows.length, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const r of rows) {
    const s = String(r.severity || 'UNKNOWN').toLowerCase();
    if (s in t && s !== 'total') t[s]++; else t.unknown++;
  }
  return t;
}

// Dependency page: unique vulnerabilities, unique packages (with their vulnerability count), licences per package.
function dependencyView(components) {
  const vulnerable = dedupe((components || []).filter(c => c.cve_id), dependencyKey);
  const byPackage = new Map();
  for (const c of components || []) {
    const k = packageKey(c);
    const p = byPackage.get(k) || { pkg_name: c.pkg_name, pkg_version: c.pkg_version, pkg_type: c.pkg_type, license: c.license, cves: new Set(), severity: null };
    if (c.cve_id) { p.cves.add(c.cve_id); if (p.severity === null || rank(c.severity) < rank(p.severity)) p.severity = c.severity; }
    if (!p.license && c.license) p.license = c.license;
    byPackage.set(k, p);
  }
  const packages = [...byPackage.values()].map(({ cves, ...p }) => ({ ...p, vulnerabilities: cves.size, cve_id: cves.size ? [...cves][0] : null, severity: p.severity || (cves.size ? 'UNKNOWN' : 'NONE') }));
  const licenseMap = {};
  for (const p of packages) { const l = p.license || 'Unknown'; licenseMap[l] = (licenseMap[l] || 0) + 1; }
  return { vulnerable, packages, licenses: Object.entries(licenseMap).map(([name, value]) => ({ name, value })),
    summary: { ...totals(vulnerable), packages: packages.length, rawRecords: (components || []).filter(c => c.cve_id).length } };
}

function iacView(rows) {
  const findings = dedupe(rows, iacKey);
  return { findings, summary: { ...totals(findings), files: new Set(findings.map(f => f.config_file)).size, rawRecords: (rows || []).length } };
}

module.exports = { dedupe, dependencyView, iacView, totals, dependencyKey, iacKey };
