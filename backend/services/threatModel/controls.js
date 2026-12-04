'use strict';
// Module 3 FE-5: map threats to the security controls CloudSentinel really runs, and derive a status per threat from
// one pipeline execution.
//
// Pipeline controls (stage names from services/orchestrator.js): they run during a pipeline execution and leave
// evidence that can be checked. Platform controls (Secrets, Monitoring, auto-deploy confirmation) exist in the code
// but do not test the repository during a run, so a threat covered only by them is NOT_COVERED (manual review).
//
// Status per threat for one execution:
//   CONFIRMED    a finding of that execution matches the threat (CWE / rule identity / Kyverno policy); linked
//   MITIGATED    at least one mapped pipeline control ran in that execution and reported nothing matching
//   NOT_COVERED  no pipeline stage checks this threat (needs manual review)
//   PENDING      mapped pipeline controls have not run (yet) in that execution, e.g. the pipeline stopped early
const CONTROLS = {
  ML_SAST: { name: 'ML SAST', stage: 'SAST', pipeline: true, sources: ['SAST'], where: 'backend/routes/sast, services-ml/ml-sast', what: 'Source code analysis by the trained ml-sast model.' },
  DEPENDENCY: { name: 'Dependency scan (Trivy)', stage: 'Dependency', pipeline: true, sources: ['DEPENDENCY'], where: 'backend/routes/dependency.js', what: 'Known vulnerabilities in third-party packages (SBOM).' },
  IAC: { name: 'IaC + committed-secret scan (Trivy)', stage: 'IaC', pipeline: true, sources: ['IAC'], where: 'backend/routes/iac.js, backend/services/secretScan.js', what: 'Dockerfile, Kubernetes and Terraform misconfigurations; committed secrets.' },
  IMAGE: { name: 'Container image scan (Trivy)', stage: 'Deploy', pipeline: true, sources: ['IMAGE'], where: 'backend/services/imageVulnerabilityScan.js', what: 'OS and language packages in the built image.' },
  ML_DAST: { name: 'ML DAST', stage: 'DAST', pipeline: true, sources: ['DAST', 'ACTIVE_DAST'], where: 'backend/routes/dast.js, services-ml/ml-dast', what: 'Requests against the running staging copy: injection, XSS, traversal, redirects, CSRF and header/cookie/CORS checks.' },
  KYVERNO: { name: 'Kyverno policies', stage: 'Deploy', pipeline: true, sources: [], where: 'k8s/kyverno/policies, backend/services/kubernetesPolicy.js', what: 'Admission: non-root, no privileged containers, resource limits, no latest tag, required labels.' },
  SECRETS_MODULE: { name: 'Secrets module', stage: null, pipeline: false, sources: [], where: 'backend/services/secretsService.js', what: 'Kubernetes secret inventory, expiry and rotation alerts (Module 9).' },
  MONITORING: { name: 'Monitoring / alerts', stage: null, pipeline: false, sources: [], where: 'backend/services/threatDetection.js, k8s/monitoring', what: 'Log collection, abnormal-activity rules and alerts (Module 11).' },
  AUTO_DEPLOY_CONFIRM: { name: 'Auto-deploy architecture confirmation', stage: null, pipeline: false, sources: [], where: 'backend/services/autoDeploy', what: 'The owner confirms the detected architecture before infrastructure is created.' },
};
const STATUSES = ['CONFIRMED', 'MITIGATED', 'NOT_COVERED', 'PENDING'];

function controlNames(ids) { return ids.map(id => CONTROLS[id]?.name || id); }

// Whether a normalized governance finding (services/governance/normalize.js) matches a threat's rule.
function findingMatches(rule, threat, finding) {
  const m = rule.match || {};
  const sources = new Set(rule.controls.flatMap(c => CONTROLS[c]?.sources || []));
  if (!sources.has(finding.source)) return false;
  const refs = (finding.references || []).map(r => String(r).toUpperCase());
  const hit = (m.cwes || []).some(c => refs.includes(c)) || (m.identity && m.identity.test(`${finding.identity} ${finding.title}`)) || (m.anyFrom || []).includes(finding.source);
  if (!hit) return false;
  // A file-located finding (SAST / IaC) belongs to the component whose directory contains it.
  const dir = threat.componentDir;
  if (dir && ['SAST', 'IAC'].includes(finding.source) && finding.location && !String(finding.location).startsWith(dir + '/')) return false;
  return true;
}

// evidence: { executionId, ran: { CONTROL_ID: true }, findings: [normalized], kyverno: { ran, violations: [{policy,rule,message}] } }
function statusFor(rule, threat, evidence) {
  const pipelineControls = rule.controls.filter(c => CONTROLS[c]?.pipeline);
  if (!pipelineControls.length) return { status: 'NOT_COVERED', linkedFindings: [] };
  if (!evidence) return { status: 'PENDING', linkedFindings: [] };
  const linked = (evidence.findings || []).filter(f => findingMatches(rule, threat, f)).slice(0, 20).map(f => ({
    source: f.source, identity: f.identity, title: f.title, severity: f.severity, location: f.location, references: f.references,
    scanId: f.evidence?.scanId || null, sourceRecordId: f.evidence?.sourceRecordId || null }));
  if (pipelineControls.includes('KYVERNO') && rule.match?.kyverno && evidence.kyverno?.violations?.length) {
    for (const v of evidence.kyverno.violations) if (rule.match.kyverno.test(v.policy)) linked.push({ source: 'KYVERNO', identity: v.policy, title: `${v.policy}/${v.rule}`, severity: 'HIGH', location: 'Kubernetes admission (server dry-run)', references: [], message: String(v.message || '').slice(0, 300) });
  }
  if (linked.length) return { status: 'CONFIRMED', linkedFindings: linked };
  if (pipelineControls.some(c => evidence.ran?.[c])) return { status: 'MITIGATED', linkedFindings: [] };
  return { status: 'PENDING', linkedFindings: [] };
}

module.exports = { CONTROLS, STATUSES, statusFor, findingMatches, controlNames };
