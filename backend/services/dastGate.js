'use strict';
// DAST security gate (ml-dast).
//
// Until now nothing read the DAST findings: the stage was marked completed whatever the scan found (run #141 stored five HIGH
// findings and went on to Promote). The gate follows the intended design:
//
//   BLOCKS       a CONFIRMED ACTIVE finding at a gate severity (default CRITICAL, HIGH):
//                  sql_injection (CWE-89), reflected_xss and stored_xss (CWE-79), os_command_injection (CWE-78),
//                  path_traversal (CWE-22), open_redirect (CWE-601)
//   NEVER BLOCKS passive_* header and cookie checks, the CSRF heuristic (csrf_heuristic), the "DAST coverage incomplete"
//                notice (coverage_incomplete) and any other finding type: only the list above can stop a run.
//
// ml-dast reports an open redirect as MEDIUM, so by default it does not block; DAST_GATE_SEVERITIES=CRITICAL,HIGH,MEDIUM
// makes it block (no passive or heuristic finding is above LOW, and they are not in the list anyway).
//
//   DAST_GATE=on|off                  default on; off disables the gate (the findings are still stored and shown)
//   DAST_GATE_SEVERITIES=CRITICAL,HIGH  comma list of CRITICAL, HIGH, MEDIUM, LOW; invalid value fails closed (the stage does not pass)
//
// The gate applies to the ml-dast engine only (DAST_ENGINE=ml, the default). It reads the persisted rows of the DAST scan of THIS
// execution, like the SAST, Dependency and IaC gates, and fails closed when that evidence is missing or does not add up.
const { parseList } = require('./vulnerabilityGate');

const CONFIRMED_ACTIVE = Object.freeze({
  sql_injection: 89, reflected_xss: 79, stored_xss: 79, os_command_injection: 78, path_traversal: 22, open_redirect: 601,
});
const LABEL = {
  sql_injection: 'SQL injection', reflected_xss: 'reflected XSS', stored_xss: 'stored XSS', os_command_injection: 'command injection',
  path_traversal: 'path traversal', open_redirect: 'open redirect',
};
const DEFAULT_SEVERITIES = ['CRITICAL', 'HIGH'];
const OFF = new Set(['off', 'false', '0', 'no']);
const ON = new Set(['on', 'true', '1', 'yes']);

function policy(env = process.env) {
  const raw = String(env.DAST_GATE ?? 'on').trim().toLowerCase();
  if (!OFF.has(raw) && !ON.has(raw)) {
    throw Object.assign(new Error(`DAST_GATE must be on or off (got "${env.DAST_GATE}")`), { code: 'GATE_CONFIG_INVALID' });
  }
  return { enabled: ON.has(raw), severities: parseList(env.DAST_GATE_SEVERITIES, DEFAULT_SEVERITIES, 'DAST_GATE_SEVERITIES') };
}

// What one stored finding is, for the gate.
function kindOf(row) {
  const type = String(row?.attack_type || '');
  if (Object.prototype.hasOwnProperty.call(CONFIRMED_ACTIVE, type) && Number(row.cwe_id) === CONFIRMED_ACTIVE[type]) return 'confirmed';
  if (/^passive_/.test(type)) return 'passive';
  if (type === 'csrf_heuristic') return 'heuristic';
  if (type === 'coverage_incomplete') return 'coverage';
  return 'other';
}

// rows: dast_findings rows of one scan. Returns what blocks and what was set aside, with a readable reason.
function evaluateRows(rows, pol = policy()) {
  const counts = { confirmed: 0, passive: 0, heuristic: 0, coverage: 0, other: 0 };
  const blocking = [];
  for (const row of rows || []) {
    const kind = kindOf(row);
    counts[kind] += 1;
    const severity = String(row?.severity || '').toUpperCase();
    if (kind === 'confirmed' && pol.severities.includes(severity)) {
      blocking.push({ attack_type: row.attack_type, severity, cwe_id: Number(row.cwe_id), endpoint: String(row.endpoint || ''), method: String(row.method || ''), param: String(row.param || '') });
    }
  }
  const where = f => { try { return new URL(f.endpoint).pathname; } catch { return f.endpoint.slice(0, 80); } };
  const reason = blocking.slice(0, 5).map(f => `${f.severity} ${LABEL[f.attack_type]} (CWE-${f.cwe_id}) at ${f.method} ${where(f)}${f.param ? ` [${f.param}]` : ''}`).join('; ')
    + (blocking.length > 5 ? `; and ${blocking.length - 5} more` : '');
  return { blocked: blocking.length > 0, blocking, counts, reason, policy: pol };
}

// Gate of one pipeline execution. db: anything with query(). Never throws for missing data: it says so.
//   { applies: false }                        gate off, or not the ml-dast engine
//   { applies: true, evidenceFound: false }   no completed baseline DAST scan of this execution
//   { applies: true, evidenceFound: true, evidenceConsistent, blocked, blocking, counts, reason }
async function check(db, { projectId, executionId }, env = process.env) {
  const pol = policy(env);
  if (!pol.enabled) return { applies: false, reason: 'DAST_GATE=off', policy: pol };
  const scan = (await db.query(
    "SELECT id, scan_engine, total_findings FROM dast_scans WHERE project_id = $1 AND pipeline_execution_id = $2 AND scan_mode = 'BASELINE' AND status = 'COMPLETED' ORDER BY id DESC LIMIT 1",
    [projectId, executionId])).rows[0];
  if (!scan) return { applies: true, evidenceFound: false, policy: pol };
  if (scan.scan_engine !== 'ml') return { applies: false, reason: 'not the ml-dast engine', policy: pol };
  const rows = (await db.query(
    'SELECT alert, attack_type, severity, endpoint, method, param, cwe_id FROM dast_findings WHERE project_id = $1 AND scan_id = $2',
    [projectId, scan.id])).rows;
  const evidenceConsistent = Number.isInteger(Number(scan.total_findings)) && Number(scan.total_findings) === rows.length;
  return { applies: true, evidenceFound: true, evidenceConsistent, scanId: scan.id, ...evaluateRows(rows, pol) };
}

function describe(pol = policy()) {
  return pol.enabled
    ? `blocks confirmed active findings (SQL injection, reflected and stored XSS, command injection, path traversal, open redirect) at ${pol.severities.join('/')}; passive checks, the CSRF heuristic and coverage notices never block`
    : 'off';
}

module.exports = { CONFIRMED_ACTIVE, DEFAULT_SEVERITIES, policy, kindOf, evaluateRows, check, describe };
