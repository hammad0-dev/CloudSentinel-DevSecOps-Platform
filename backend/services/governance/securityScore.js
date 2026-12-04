'use strict';
// The one security score (Dashboard, Compliance, reports). Documented in docs/security-score.md.
//
// Per project with at least one complete core scan (SAST, Dependency, IaC, Image, DAST):
//   score = max(0, 100 - 25 x Critical - 10 x High - min(20, 2 x Medium) - min(5, 0.5 x Low))
// counting unique unresolved findings (OPEN and ACCEPTED_RISK; RESOLVED and FALSE_POSITIVE do not count). Unknown
// severity counts as Medium, Info as nothing. Overall = rounded mean of the assessed projects' scores. Projects with
// no complete scan are "Not assessed" and left out of the mean; coverage (complete project/scanner results out of
// projects x 5) is reported next to the score, never multiplied into it.
//
// Medium and Low are capped so that volume alone cannot sink the score: a project with no Critical or High finding
// scores at least 75.
const CORE = ['SAST', 'DEPENDENCY', 'IAC', 'IMAGE', 'DAST'];
const DEDUCT = { CRITICAL: 25, HIGH: 10 };
const CAPS = { MEDIUM: { each: 2, max: 20 }, LOW: { each: 0.5, max: 5 } };
const UNRESOLVED = new Set(['OPEN', 'ACCEPTED_RISK']);

const methodology = 'Security score per project = 100 - 25 per Critical - 10 per High - 2 per Medium (at most 20) - 0.5 per Low (at most 5), floor 0, counting unique unresolved findings (open or accepted risk; Unknown counts as Medium, Info as 0). Only projects with at least one complete scan are scored; the overall score is the average of those projects. Coverage (complete scanner results out of 5 per project) is shown separately. A project without Critical or High findings scores at least 75. This is a prioritisation indicator, not CVSS, a certification or proof of security.';

function counts(findings) {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    if (f.source === 'THREAT_MODEL') continue; // modeled threats are not scanner findings and never lower the score
    if (!UNRESOLVED.has(f.status)) continue;
    const s = f.severity === 'UNKNOWN' ? 'MEDIUM' : f.severity;
    if (s in c) c[s]++;
  }
  return c;
}

function projectScore(c) {
  const deduction = DEDUCT.CRITICAL * c.CRITICAL + DEDUCT.HIGH * c.HIGH + Math.min(CAPS.MEDIUM.max, CAPS.MEDIUM.each * c.MEDIUM) + Math.min(CAPS.LOW.max, CAPS.LOW.each * c.LOW);
  return Math.max(0, Math.round(100 - deduction));
}

// findings: [{ project_id, status, severity }], scans: latest governance scan per project/source, projects: [{ id }]
function score(findings, scans, projects) {
  const slots = projects.length * CORE.length;
  const complete = scans.filter(s => CORE.includes(s.source) && s.details_complete);
  const assessedIds = new Set(complete.map(s => String(s.project_id)));
  // Older callers pass scans without project_id: treat every project as assessed when any complete scan exists.
  const legacy = complete.length && complete.every(s => s.project_id === undefined);
  const perProject = projects.map(p => {
    const mine = findings.filter(f => f.project_id === undefined || String(f.project_id) === String(p.id));
    const c = counts(mine);
    const assessed = legacy || assessedIds.has(String(p.id));
    return { projectId: p.id, assessed, counts: c, value: assessed ? projectScore(c) : null,
      coverage: legacy ? null : complete.filter(s => String(s.project_id) === String(p.id)).length / CORE.length };
  });
  const scored = perProject.filter(p => p.value !== null);
  const value = scored.length ? Math.round(scored.reduce((n, p) => n + p.value, 0) / scored.length) : null;
  const coverage = slots ? Math.min(1, complete.length / slots) : 0;
  return { value, assessedSlots: complete.length, totalSlots: slots, coverage, partialCoverage: coverage < 1, perProject,
    counts: counts(findings), formula: { critical: DEDUCT.CRITICAL, high: DEDUCT.HIGH, medium: CAPS.MEDIUM, low: CAPS.LOW }, methodology };
}

module.exports = { score, projectScore, counts, methodology, CORE };
