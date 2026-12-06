'use strict';
// DAST security gate (services/dastGate.js, wired in services/orchestrator.js after the DAST stage).
//
// Intended design: confirmed active findings (SQL injection CWE-89, reflected and stored XSS CWE-79, command injection CWE-78,
// path traversal CWE-22, open redirect CWE-601) at HIGH or CRITICAL block the run before Promote. Passive header and cookie checks,
// the CSRF heuristic and the "DAST coverage incomplete" notices are informational and never block.
//
// The fixtures in test/fixtures/dast-findings-*.json are what ml-dast v4 (this branch) really returned for local copies of the
// intentionally vulnerable PHP test app (run #141's app), the clean TaskBoard three-tier app and the clean two-tier Node app.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const gate = require('../services/dastGate');

const fixture = name => JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', `dast-findings-${name}.json`), 'utf8'));
const php = fixture('php-vulnerable'), taskboard = fixture('taskboard-clean'), twoTier = fixture('two-tier-clean');
const finding = (attack_type, severity, cwe_id, extra = {}) => ({ alert: attack_type, attack_type, severity, cwe_id, endpoint: 'http://staging.invalid/x', method: 'GET', param: 'q', ...extra });

// A database with the DAST scan of one execution, shaped like the dast_scans / dast_findings tables.
function dbWith(findings, { engine = 'ml', total = findings.length, scan = true } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (/FROM dast_scans/.test(sql)) return { rows: scan ? [{ id: 64, scan_engine: engine, total_findings: total }] : [] };
      if (/FROM dast_findings/.test(sql)) return { rows: findings };
      return { rows: [] };
    },
  };
}

// ---- policy -------------------------------------------------------------------------------------------------------------
test('policy: on by default, CRITICAL and HIGH block, MEDIUM can be added, off disables, an invalid value fails closed', () => {
  assert.deepEqual(gate.policy({}), { enabled: true, severities: ['CRITICAL', 'HIGH'] });
  assert.deepEqual(gate.policy({ DAST_GATE_SEVERITIES: 'high,medium' }).severities, ['HIGH', 'MEDIUM']);
  assert.equal(gate.policy({ DAST_GATE: 'off' }).enabled, false);
  assert.equal(gate.policy({ DAST_GATE: 'on' }).enabled, true);
  assert.throws(() => gate.policy({ DAST_GATE: 'maybe' }), /DAST_GATE must be on or off/);
  assert.throws(() => gate.policy({ DAST_GATE_SEVERITIES: 'HIGH,SEVERE' }), /DAST_GATE_SEVERITIES/);
});

test('every confirmed active finding type blocks at HIGH and at CRITICAL', () => {
  for (const [type, cwe] of Object.entries(gate.CONFIRMED_ACTIVE)) {
    for (const severity of ['HIGH', 'CRITICAL']) assert.equal(gate.evaluateRows([finding(type, severity, cwe)]).blocked, true, `${type} ${severity}`);
  }
  assert.deepEqual(Object.values(gate.CONFIRMED_ACTIVE).sort((a, b) => a - b), [22, 78, 79, 79, 89, 601]);
});

test('passive checks, the CSRF heuristic, coverage notices and unknown types never block, whatever severity they carry', () => {
  const never = [finding('passive_missing_csp', 'HIGH', 693), finding('passive_cookie_no_httponly', 'CRITICAL', 1004), finding('csrf_heuristic', 'HIGH', 352),
    finding('coverage_incomplete', 'HIGH', null), finding('something_new', 'CRITICAL', 79)];
  const out = gate.evaluateRows(never);
  assert.equal(out.blocked, false);
  assert.deepEqual(out.counts, { confirmed: 0, passive: 2, heuristic: 1, coverage: 1, other: 1 });
});

test('a confirmed type below the gate severity, or with a mismatched CWE, does not block', () => {
  assert.equal(gate.evaluateRows([finding('sql_injection', 'MEDIUM', 89), finding('reflected_xss', 'LOW', 79)]).blocked, false);
  assert.equal(gate.evaluateRows([finding('sql_injection', 'HIGH', 79)]).blocked, false, 'attack_type and CWE must agree');
  assert.equal(gate.evaluateRows([finding('open_redirect', 'MEDIUM', 601)]).blocked, false, 'ml-dast reports an open redirect as MEDIUM: not blocking by default');
  assert.equal(gate.evaluateRows([finding('open_redirect', 'MEDIUM', 601)], gate.policy({ DAST_GATE_SEVERITIES: 'CRITICAL,HIGH,MEDIUM' })).blocked, true);
});

// ---- the three real scan results ------------------------------------------------------------------------------------
test('the vulnerable PHP app (run #141) is blocked at DAST, with a readable reason', async () => {
  const out = await gate.check(dbWith(php.findings), { projectId: 33, executionId: 141 }, {});
  assert.equal(out.applies, true); assert.equal(out.evidenceConsistent, true); assert.equal(out.blocked, true);
  // reflected XSS x4, stored XSS x2, SQL injection, path traversal, command injection: 9 HIGH; the open redirect is MEDIUM
  assert.equal(out.blocking.length, 9);
  assert.deepEqual([...new Set(out.blocking.map(f => f.attack_type))].sort(), ['os_command_injection', 'path_traversal', 'reflected_xss', 'sql_injection', 'stored_xss']);
  assert.match(out.reason, /HIGH (reflected XSS|SQL injection|path traversal|command injection)/);
  assert.match(out.reason, /\/search\.php \[q\]/);
  assert.deepEqual(out.counts, { confirmed: 10, passive: 5, heuristic: 1, coverage: 0, other: 0 });
  const withMedium = await gate.check(dbWith(php.findings), { projectId: 33, executionId: 141 }, { DAST_GATE_SEVERITIES: 'CRITICAL,HIGH,MEDIUM' });
  assert.equal(withMedium.blocking.length, 10, 'with MEDIUM in the list the open redirect blocks too');
});

test('the clean TaskBoard and two-tier apps pass; so does a run with only passive or coverage findings', async () => {
  for (const [name, data] of [['TaskBoard', taskboard], ['two-tier', twoTier]]) {
    const out = await gate.check(dbWith(data.findings), { projectId: 1, executionId: 1 }, {});
    assert.equal(out.blocked, false, name); assert.equal(out.evidenceConsistent, true, name);
  }
  assert.deepEqual(twoTier.findings.map(f => f.attack_type).sort(), ['coverage_incomplete', 'passive_missing_nosniff']);
  // only the passive, heuristic and coverage rows of the vulnerable app's own scan
  const informational = php.findings.filter(f => /^passive_|csrf_heuristic|coverage_incomplete/.test(f.attack_type));
  assert.ok(informational.length >= 6);
  assert.equal((await gate.check(dbWith(informational), { projectId: 33, executionId: 141 }, {})).blocked, false);
  const coverageOnly = [{ ...finding('coverage_incomplete', 'INFORMATIONAL', null), alert: 'DAST coverage incomplete' }];
  assert.equal((await gate.check(dbWith(coverageOnly), { projectId: 1, executionId: 1 }, {})).blocked, false);
});

// ---- evidence ---------------------------------------------------------------------------------------------------------
test('the gate reads the scan of THIS execution and fails closed on missing or inconsistent evidence', async () => {
  const db = dbWith(php.findings);
  await gate.check(db, { projectId: 33, executionId: 141 }, {});
  assert.deepEqual(db.calls[0].params, [33, 141]);
  assert.match(db.calls[0].sql, /pipeline_execution_id = \$2/); assert.match(db.calls[0].sql, /scan_mode = 'BASELINE'/); assert.match(db.calls[0].sql, /status = 'COMPLETED'/);
  assert.equal((await gate.check(dbWith([], { scan: false }), { projectId: 1, executionId: 1 }, {})).evidenceFound, false);
  assert.equal((await gate.check(dbWith(php.findings, { total: 3 }), { projectId: 1, executionId: 1 }, {})).evidenceConsistent, false);
});

test('the gate is off with DAST_GATE=off and does not apply to the legacy ZAP engine', async () => {
  assert.equal((await gate.check(dbWith(php.findings), { projectId: 1, executionId: 1 }, { DAST_GATE: 'off' })).applies, false);
  assert.equal((await gate.check(dbWith(php.findings, { engine: 'zap' }), { projectId: 1, executionId: 1 }, {})).applies, false);
});

// ---- the pipeline: blocked at DAST, Promote never reached --------------------------------------------------------------
const dbPath = require.resolve('../db');
const deploymentPath = require.resolve('../services/deployment');
const orchestratorPath = require.resolve('../services/orchestrator');
const axiosPath = require.resolve('axios');
const installMock = (p, exports) => { require.cache[p] = { id: p, filename: p, loaded: true, exports, children: [], paths: [] }; };
test.afterEach(() => { for (const p of [orchestratorPath, deploymentPath, dbPath, axiosPath]) delete require.cache[p]; });

async function runPipelineWith(findings, extra = {}) {
  process.env.JWT_SECRET = process.env.JWT_SECRET || 'dast-gate-test-secret';
  const queries = [];
  installMock(dbPath, {
    query: async (sql, params) => {
      queries.push({ sql, params });
      if (sql.includes('FROM scan_history sh')) return { rows: [{ total_issues: 0, critical: 0, high: 0, medium: 0, low: 0, persisted_total: 0, distinct_total: 0, security_critical: 0, security_high: 0, hotspots_pending: 0, unknown_types: 0, persisted_critical: 0, persisted_high: 0, persisted_medium: 0, persisted_low: 0 }], rowCount: 1 };
      if (sql.includes('SELECT critical')) return { rows: [{ critical: 0 }], rowCount: 1 };
      if (/FROM dast_scans/.test(sql)) return { rows: extra.noScan ? [] : [{ id: 64, scan_engine: 'ml', total_findings: findings.length }] };
      if (/FROM dast_findings/.test(sql)) return { rows: findings };
      return { rows: [], rowCount: 1 };
    },
  });
  installMock(deploymentPath, { deployProject: async () => ({ stagingUrl: 'http://staging.invalid' }) });
  installMock(axiosPath, { post: async () => ({ data: {} }) });
  const { runPipeline } = require(orchestratorPath);
  await runPipeline(141, 33, 7);
  const status = queries.filter(q => /UPDATE pipeline_executions SET status/.test(q.sql));
  return { queries, status, reachedPromote: queries.some(q => /promote_target, promote_approval FROM projects/.test(q.sql)),
    stages: queries.filter(q => /SET stages_completed/.test(q.sql)).map(q => q.params[0]).pop() };
}

test('pipeline: the vulnerable PHP findings stop the run at DAST (STAGE_FAILED, reason names the findings, Promote never reached)', async () => {
  const out = await runPipelineWith(php.findings);
  const failed = out.status.find(q => /STAGE_FAILED/.test(q.sql));
  assert.ok(failed, 'the run is marked STAGE_FAILED');
  assert.match(failed.params[0], /^DAST security gate blocked the run: /);
  assert.match(failed.params[0], /HIGH reflected XSS \(CWE-79\) at (GET|POST) \/(search|user|guestbook)/);
  assert.equal(failed.params[1], 141);
  assert.ok(!out.status.some(q => /'COMPLETED'/.test(q.sql)), 'never COMPLETED');
  assert.equal(out.reachedPromote, false, 'the Promote stage is never reached');
  assert.equal(out.stages, 'SAST, Dependency, IaC, Deploy, DAST', 'DAST ran: it is recorded as the stage that was gated');
});

test('pipeline: the clean TaskBoard and two-tier scans, and a passive-only scan, complete and reach Promote', async () => {
  const informational = php.findings.filter(f => /^passive_|csrf_heuristic/.test(f.attack_type));
  for (const [name, findings] of [['TaskBoard', taskboard.findings], ['two-tier', twoTier.findings], ['passive and heuristic only', informational]]) {
    const out = await runPipelineWith(findings);
    assert.ok(out.status.some(q => /status = 'COMPLETED'/.test(q.sql) && q.params[0] === 141), `${name}: COMPLETED`);
    assert.ok(!out.status.some(q => /STAGE_FAILED/.test(q.sql)), `${name}: not failed`);
    assert.equal(out.reachedPromote, true, `${name}: reaches Promote`);
    delete require.cache[orchestratorPath]; delete require.cache[dbPath]; delete require.cache[deploymentPath]; delete require.cache[axiosPath];
  }
});

test('pipeline: a DAST scan with no stored evidence, or an invalid gate setting, stops the run (fail closed)', async () => {
  const missing = await runPipelineWith([], { noScan: true });
  assert.match(missing.status.find(q => /STAGE_FAILED/.test(q.sql)).params[0], /Missing or inconsistent completed DAST evidence/);
  assert.equal(missing.reachedPromote, false);
  delete require.cache[orchestratorPath]; delete require.cache[dbPath]; delete require.cache[deploymentPath]; delete require.cache[axiosPath];
  process.env.DAST_GATE = 'perhaps';
  try {
    const invalid = await runPipelineWith(taskboard.findings);
    assert.match(invalid.status.find(q => /STAGE_FAILED/.test(q.sql)).params[0], /DAST security gate could not be evaluated/);
    assert.equal(invalid.reachedPromote, false);
  } finally { delete process.env.DAST_GATE; }
});

test('pipeline: DAST_GATE=off keeps the old behaviour (findings stored, run goes on)', async () => {
  process.env.DAST_GATE = 'off';
  try {
    const out = await runPipelineWith(php.findings);
    assert.ok(out.status.some(q => /status = 'COMPLETED'/.test(q.sql)));
    assert.equal(out.reachedPromote, true);
  } finally { delete process.env.DAST_GATE; }
});

// ---- report: the DAST stage of a gated run is Blocked, not Passed -----------------------------------------------------------
test('report: a run stopped by the DAST gate shows DAST as Blocked and the earlier stages as Passed', () => {
  const R = require('../services/executionReport');
  const scan = { status: 'COMPLETED', started_at: '2026-12-05T17:55:47.323Z', completed_at: '2026-12-05T17:56:23.333Z' };
  const rows = R.stages({ id: 141, status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST', failure_reason: 'DAST security gate blocked the run' },
    { sast: scan, dependency: scan, iac: scan, dast: scan }, { status: 'SUCCESS' });
  const by = Object.fromEntries(rows.map(r => [r.stage, r.result]));
  assert.deepEqual([by.SAST, by.Dependency, by.IaC, by.DAST], ['PASSED', 'PASSED', 'PASSED', 'BLOCKED']);
  const ok = R.stages({ id: 142, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST' }, { sast: scan, dependency: scan, iac: scan, dast: scan }, { status: 'SUCCESS' });
  assert.equal(ok.find(r => r.stage === 'DAST').result, 'PASSED');
  const promoteFailed = R.stages({ id: 143, status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST, Promote' }, { sast: scan, dependency: scan, iac: scan, dast: scan }, { status: 'SUCCESS' });
  assert.equal(promoteFailed.find(r => r.stage === 'DAST').result, 'PASSED', 'a later failure does not turn DAST into Blocked');
});
