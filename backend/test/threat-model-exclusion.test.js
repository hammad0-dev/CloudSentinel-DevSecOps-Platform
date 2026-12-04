'use strict';
// Module 3: modeled threats (governance source THREAT_MODEL) are imported for review only. They must never change the
// security score, the dashboard counts, the compliance assessment or the pipeline gate. Every test has a control (a real
// scanner finding of the same severity does change the number), so a test cannot pass by testing nothing.
const test = require('node:test');
const assert = require('node:assert/strict');
const { normalize } = require('../services/governance/normalize');
const { mapFinding } = require('../services/governance/registry');
const { score, counts } = require('../services/governance/securityScore');
const { scope, filters } = require('../services/governance/query');
const { buildCompliance } = require('../services/governance/assessments');
const { requiredStages } = require('../services/promoteStage');
const { gateResult } = require('../services/autoDeploy/service');

// A CRITICAL modeled threat as the importer stores it (normalize.js), mapped to OWASP A01 and CWE-89.
const threatRow = { rule_id: 'TM-AUTH-001', title: 'Spoofed caller', description: 'No authentication on the API', impact: 'Account takeover', severity: 'CRITICAL', component_name: 'api', mitigation: 'Require a token', references: ['A01:2021', 'CWE-89'], evidence: [{ file: 'server.js', line: 3 }] };
function stored(source, row, status = 'OPEN') {
  const f = { id: Math.floor(Math.random() * 1e6), project_id: 1, status, ...normalize(source, row, { project_id: 1, scan_id: '1', scanMode: 'X' }) };
  f.mappings = mapFinding(f);
  return f;
}
const threat = () => stored('THREAT_MODEL', threatRow);
// The same severity from a real scanner: a SAST VULNERABILITY on the same CWE.
const scannerFinding = () => stored('SAST', { rule: 'ml:CWE-89', message: 'SQL injection CWE-89', file_path: 'server.js', line_number: 3, severity: 'CRITICAL', issue_type: 'VULNERABILITY' });

test('normalize: a modeled threat is a HOTSPOT_REVIEW, never a VULNERABILITY', () => {
  const f = threat();
  assert.equal(f.source, 'THREAT_MODEL'); assert.equal(f.classification, 'HOTSPOT_REVIEW'); assert.equal(f.severity, 'CRITICAL');
  assert.equal(scannerFinding().classification, 'VULNERABILITY');
});

// ---- security score --------------------------------------------------------------------------------------------
const projects = [{ id: 1 }];
const scans = ['SAST', 'DEPENDENCY', 'IAC', 'IMAGE', 'DAST'].map(source => ({ project_id: 1, source, details_complete: true }));

test('security score: 50 CRITICAL modeled threats change nothing (score, counts, per-project)', () => {
  const clean = score([], scans, projects);
  const withThreats = score(Array.from({ length: 50 }, threat), scans, projects);
  assert.equal(clean.value, 100);
  assert.equal(withThreats.value, 100);
  assert.deepEqual(withThreats.counts, clean.counts); assert.deepEqual(withThreats.perProject, clean.perProject);
  assert.deepEqual(counts(Array.from({ length: 3 }, threat)), { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 });
});

test('security score control: one CRITICAL scanner finding does lower it (25 points)', () => {
  assert.equal(score([scannerFinding()], scans, projects).value, 75);
  assert.equal(score([scannerFinding(), ...Array.from({ length: 10 }, threat)], scans, projects).value, 75); // threats add nothing on top
});

// ---- listings, dashboard counts, summaries -----------------------------------------------------------------------
test('governance listing: THREAT_MODEL is excluded unless that source is selected', () => {
  const none = scope(7, filters({}));
  assert.match(none.where, /g\.source<>'THREAT_MODEL'/);
  const others = scope(7, filters({ source: 'SAST' }));
  assert.match(others.where, /g\.source=\$\d/); assert.doesNotMatch(others.where, /THREAT_MODEL/); assert.ok(others.params.includes('SAST'));
  const only = scope(7, filters({ source: 'THREAT_MODEL' }));
  assert.ok(only.params.includes('THREAT_MODEL')); assert.doesNotMatch(only.where, /<>/);
  assert.throws(() => filters({ source: 'NOT_A_SOURCE' }), /Invalid source/);
});

test('project summary (dashboard card counts) filters THREAT_MODEL out in SQL', async () => {
  const { summary } = require('../services/projectSummary');
  const sql = [];
  const pool = { query: async (text) => { sql.push(text); return { rows: /FROM projects/.test(text) ? [{ id: 1, name: 'p', created_at: new Date() }] : [] }; } };
  await summary(pool, 7);
  const q = sql.find(s => /FROM governance_findings/.test(s));
  assert.ok(q, 'the open-findings query ran'); assert.match(q, /source <> 'THREAT_MODEL'/);
});

test('alert source list names scanners only (no THREAT_MODEL)', () => {
  const src = require('node:fs').readFileSync(require.resolve('../services/eventAlerts'), 'utf8');
  const m = /f\.source IN \(([^)]*)\)/.exec(src);
  assert.ok(m); assert.doesNotMatch(m[1], /THREAT/);
});

// ---- compliance -------------------------------------------------------------------------------------------------
function compliance(findings) {
  const c = buildCompliance(findings, [{ id: 1, name: 'p' }], [], [], {}, findings, [{ project_id: 1, source: 'SAST', details_complete: true }, { project_id: 1, source: 'DAST', details_complete: true }]);
  return { metrics: c.owaspMetrics, slots: c.owaspProjectCategories };
}

test('compliance: modeled threats do not fail an OWASP category slot (control: a scanner finding does)', () => {
  const baseline = compliance([]);
  const withThreats = compliance(Array.from({ length: 5 }, threat));
  assert.deepEqual(withThreats.metrics, baseline.metrics);
  assert.deepEqual(JSON.stringify(withThreats.slots), JSON.stringify(baseline.slots));
  const control = compliance([scannerFinding()]);
  assert.ok(control.metrics.FAIL > 0, 'a real unresolved mapped finding fails a slot');
  assert.notDeepEqual(control.metrics, baseline.metrics);
});

// ---- the pipeline gate ------------------------------------------------------------------------------------------
test('pipeline gate: the Threat model stage is not a required stage and is never recorded as completed', () => {
  for (const env of [{}, { DAST_ACTIVE_ENABLED: 'true' }]) assert.ok(!requiredStages(env).some(s => /threat/i.test(s)));
  const passing = { id: 9, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST' };
  assert.equal(gateResult(passing).passed, true); // a run with no threat model at all passes
  const orch = require('node:fs').readFileSync(require.resolve('../services/orchestrator'), 'utf8');
  assert.ok(!/stagesCompleted\.push\(\s*["'`]Threat/i.test(orch), 'orchestrator never pushes the Threat model stage');
});

test('pipeline gate: checkCriticalFindings reads only scanner tables, so CRITICAL modeled threats cannot block a run', async () => {
  const dbPath = require.resolve('../db');
  const orchPath = require.resolve('../services/orchestrator');
  const sql = [];
  const mock = (p, exports) => { require.cache[p] = { id: p, filename: p, loaded: true, exports, children: [], paths: [] }; };
  const sastRow = { critical: 0, high: 0, medium: 0, low: 0, total_issues: 0, security_critical: 0, security_high: 0, hotspots_pending: 0, unknown_types: 0, persisted_total: 0, distinct_total: 0, persisted_critical: 0, persisted_high: 0, persisted_medium: 0, persisted_low: 0 };
  mock(dbPath, { query: async (text) => { sql.push(text); return { rows: /scan_history/.test(text) ? [sastRow] : /dependency_scans|iac_scans/.test(text) ? [{ id: 5, critical: 0 }] : [{ n: 0 }] }; } });
  delete require.cache[orchPath];
  try {
    const { checkCriticalFindings } = require('../services/orchestrator');
    for (const stage of ['SAST', 'Dependency', 'IaC']) {
      const r = await checkCriticalFindings(1, 9, stage);
      assert.equal(r.evidenceFound, true, stage); assert.equal(!!r.hasCritical, false, stage);
    }
    assert.ok(sql.length >= 3);
    for (const q of sql) assert.doesNotMatch(q, /threat_models|threats|governance_findings|THREAT_MODEL/i);
    // control: a CRITICAL in the scanner table does block
    sql.length = 0;
    mock(dbPath, { query: async (text) => ({ rows: /dependency_scans/.test(text) ? [{ id: 5, critical: 2 }] : /sbom_components/.test(text) ? { rows: [] }.rows : [] }) });
    delete require.cache[orchPath];
    const blocked = await require('../services/orchestrator').checkCriticalFindings(1, 9, 'IaC');
    assert.equal(blocked.hasCritical, true);
  } finally { delete require.cache[orchPath]; delete require.cache[dbPath]; }
});
