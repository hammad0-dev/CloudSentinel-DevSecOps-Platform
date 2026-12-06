"use strict";
// ML engine plumbing (SAST_ENGINE / DAST_ENGINE): clients, persistence, gate counting, flag defaults,
// and fail-fast behaviour when the ML service is unreachable. ML services are mocked with local HTTP
// servers; no PostgreSQL, SonarQube, ZAP or Python is needed (python3 runs the SQLite gate model).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const vm = require("vm");
const { spawnSync } = require("child_process");
const { createRequire } = require("module");

const { createMlSastClient } = require("../services/ml/mlSastClient");
const { createMlDastClient } = require("../services/ml/mlDastClient");
const engines = require("../services/ml/engines");
const { runMlSast, collectSourceFiles, toIssues } = require("../services/ml/mlSastScan");
const { runMlBaselineScan, seedConfig } = require("../services/ml/mlDastScan");
const { coerceIssueRow } = require("../routes/sast/config");
const { fingerprint } = require("../services/dastBaselineScanner");
const { normalize } = require("../services/governance/normalize");
const stageProvenance = require("../services/stageProvenance");

const SHA = "a".repeat(64);
const TRAINED = (name) => ({ name, version: "1.0.0", sha256: SHA, trained_on: "fixture-set-v1", metrics: { f1: 0.81 }, status: "trained" });
const UNTRAINED = (name) => ({ name, version: "untrained", sha256: null, trained_on: null, metrics: {}, status: "untrained" });

// ---- helpers ----
function withEnv(vars, fn) {
  const old = {};
  for (const [k, v] of Object.entries(vars)) { old[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  const restore = () => { for (const [k, v] of Object.entries(old)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } };
  return Promise.resolve().then(fn).finally(restore);
}

async function mockService({ info, findings = [], scanStatus = 200, hang = false, coverage }) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      requests.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
      if (hang) return; // never answers
      const send = (status, data) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(data)); };
      if (req.url === "/model-info") return send(200, info);
      if (req.url === "/health") return send(200, { status: "ok" });
      if (req.url === "/scan") return scanStatus === 200 ? send(200, coverage ? { findings, coverage } : { findings }) : send(scanStatus, { detail: "model scan failed: RuntimeError" });
      return send(404, { detail: "not found" });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, requests, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

async function closedPortUrl() {
  const server = http.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return `http://127.0.0.1:${port}`;
}

function sourceTree() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-sast-"));
  const write = (rel, text) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); };
  write("app.py", "import sqlite3\ncur.execute('SELECT * FROM users WHERE id=' + uid)\n");
  write("src/server.js", "app.get('/q', (req, res) => res.send(req.query.q));\n");
  write("node_modules/lodash/index.js", "module.exports = {};\n");
  write("README.md", "# fixture\n");
  return dir;
}

// In-memory scan_history/scan_results that behaves like the PostgreSQL statements sastEvidence runs.
function sastDb({ projectId = 11, scanId = 49, executionId = 23 } = {}) {
  const scan = { id: scanId, project_id: projectId, pipeline_execution_id: executionId, status: "RUNNING", sast_details_linked: false, critical: 0, high: 0, medium: 0, low: 0, total_issues: 0 };
  const results = [];
  const calls = [];
  const up = (s) => String(s || "").toUpperCase();
  const query = async (sql, params = []) => {
    calls.push({ sql, params });
    if (sql.startsWith("UPDATE scan_history SET scan_engine")) {
      if (params[1] !== scan.id || params[2] !== scan.project_id || scan.status !== "RUNNING") return { rows: [] };
      scan.scan_engine = "ml"; scan.tool_provenance = JSON.parse(params[0]); return { rows: [{ id: scan.id }] };
    }
    if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK") return { rows: [] };
    if (sql.startsWith("DELETE FROM scan_results")) { results.length = 0; return { rows: [] }; }
    if (sql.startsWith("INSERT INTO scan_results")) {
      const [project_id, scan_history_id, rule, severity, message, file_path, line_number, issue_type, hotspot_review] = params;
      results.push({ id: results.length + 1, project_id, scan_history_id, rule, severity, message, file_path, line_number, issue_type, hotspot_review });
      return { rows: [] };
    }
    if (sql.startsWith("SELECT COUNT(*)::int")) {
      const rows = results.filter((r) => r.project_id === params[0] && r.scan_history_id === params[1]);
      const n = (f) => rows.filter(f).length;
      return { rows: [{ total: rows.length, distinct_total: new Set(rows.map((r) => JSON.stringify([r.rule, r.severity, r.message, r.file_path, r.line_number]))).size,
        critical: n((r) => ["CRITICAL", "BLOCKER"].includes(up(r.severity))), high: n((r) => ["MAJOR", "HIGH"].includes(up(r.severity))),
        medium: n((r) => ["MINOR", "MEDIUM", "LOW"].includes(up(r.severity))), low: n((r) => !["CRITICAL", "BLOCKER", "MAJOR", "HIGH", "MINOR", "MEDIUM", "LOW"].includes(up(r.severity))) }] };
    }
    if (sql.trim().startsWith("UPDATE scan_history SET status = 'COMPLETED'")) {
      Object.assign(scan, { status: "COMPLETED", sast_details_linked: true, total_issues: params[0], critical: params[1], high: params[2], medium: params[3], low: params[4] });
      return { rows: [{ id: scan.id }] };
    }
    if (sql.startsWith("UPDATE scan_history SET status = 'FAILED'")) { scan.status = "FAILED"; return { rows: [] }; }
    throw new Error(`unexpected SQL in sastDb: ${sql.slice(0, 80)}`);
  };
  const client = { query, release() {} };
  return { pool: { query, connect: async () => client }, scan, results, calls };
}

// Runs the orchestrator's real SAST gate SQL over the persisted rows (SQLite model, as in
// sast-gate-counting.test.js).
function gateOver(scan, results) {
  const file = require.resolve("../services/orchestrator"), local = createRequire(file);
  const pool = { async query(sql, params) {
    if (!sql.includes("FROM scan_history sh")) return { rows: [] };
    const translated = sql.replaceAll("::int", "").replace(/COUNT\(DISTINCT \((sr\.rule, sr\.severity, sr\.message, sr\.file_path, sr\.line_number)\)\)/, "COUNT(DISTINCT json_array($1))").replaceAll("$1", "?1").replaceAll("$2", "?2");
    const out = spawnSync("python3", ["-c", `
import json,sqlite3,sys
x=json.load(sys.stdin); db=sqlite3.connect(':memory:'); db.row_factory=sqlite3.Row
db.execute('CREATE TABLE scan_history (id INTEGER PRIMARY KEY, project_id INTEGER, pipeline_execution_id INTEGER, status TEXT, sast_details_linked BOOLEAN, critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, total_issues INTEGER)')
db.execute('CREATE TABLE scan_results (id INTEGER PRIMARY KEY, project_id INTEGER, scan_history_id INTEGER, rule TEXT, severity TEXT, message TEXT, file_path TEXT, line_number INTEGER, issue_type TEXT, hotspot_review TEXT)')
for table in ['scan_history','scan_results']:
 for r in x[table]: db.execute('INSERT INTO '+table+' ('+','.join(r)+') VALUES ('+','.join('?' for _ in r)+')',list(r.values()))
print(json.dumps([dict(r) for r in db.execute(x['sql'],x['params'])]))
`], { input: JSON.stringify({ sql: translated, params, scan_history: [scan], scan_results: results }), encoding: "utf8", timeout: 5000 });
    assert.equal(out.status, 0, out.stderr);
    return { rows: JSON.parse(out.stdout) };
  } };
  const { id, project_id, pipeline_execution_id, status, sast_details_linked, critical, high, medium, low, total_issues } = scan;
  scan = { id, project_id, pipeline_execution_id, status, sast_details_linked, critical, high, medium, low, total_issues };
  const stubs = { "../db": pool, "./deployment": {}, axios: {}, jsonwebtoken: {} };
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(file, "utf8"), { module, exports: module.exports, require: (id) => (Object.hasOwn(stubs, id) ? stubs[id] : local(id)), process: { env: {} }, console: { log() {}, warn() {}, error() {} }, setTimeout });
  return module.exports.checkCriticalFindings(scan.project_id, scan.pipeline_execution_id, "SAST");
}

// In-memory dast_scans/dast_findings for the baseline persistence statements.
function dastDb({ projectId = 11, executionId = 23, stagingUrl = "http://192.168.49.2:31281" } = {}) {
  const scans = [];
  const findings = [];
  const query = async (sql, params = []) => {
    if (sql.startsWith("SELECT id, staging_url FROM deployment_history")) return { rows: [{ id: 5, staging_url: stagingUrl }] };
    if (sql.startsWith("SELECT id FROM dast_scans WHERE project_id=$1 AND status='RUNNING'")) return { rows: scans.filter((s) => s.status === "RUNNING") };
    if (sql.startsWith("INSERT INTO dast_scans")) { const s = { id: 70 + scans.length, project_id: params[0], pipeline_execution_id: params[1], target_url: params[2], status: "RUNNING", scan_mode: "BASELINE", policy_name: "ml-dast", policy_version: "pending", target_authorization: JSON.parse(params[4]), scan_engine: "ml" }; scans.push(s); return { rows: [{ id: s.id }] }; }
    if (sql.startsWith("UPDATE dast_scans SET policy_name")) { Object.assign(scans.find((s) => s.id === params[3]), { policy_name: params[0], policy_version: params[1], tool_provenance: JSON.parse(params[2]) }); return { rows: [], rowCount: 1 }; }
    if (sql.startsWith("UPDATE dast_scans SET tool_provenance = COALESCE")) { const s = scans.find((x) => x.id === params[1]); Object.assign(s.tool_provenance, JSON.parse(params[0])); return { rows: [], rowCount: 1 }; }
    if (sql.startsWith("UPDATE dast_scans SET status='FAILED'")) { const s = scans.find((x) => x.id === params[1]); if (s?.status === "RUNNING") Object.assign(s, { status: "FAILED", failure_reason: params[0] }); return { rows: [], rowCount: 1 }; }
    if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK") return { rows: [] };
    if (sql.startsWith("DELETE FROM dast_findings")) return { rows: [], rowCount: 0 };
    if (sql.startsWith("INSERT INTO dast_findings")) {
      const keys = ["scan_id", "project_id", "alert", "attack_type", "severity", "endpoint", "method", "param", "request_payload", "response_details", "cwe_id", "solution", "finding_fingerprint"];
      findings.push({ id: findings.length + 1, ...Object.fromEntries(keys.map((k, i) => [k, params[i]])) });
      return { rows: [{ id: findings.length }], rowCount: 1 };
    }
    if (sql.startsWith("SELECT COUNT(*)::int AS total")) {
      const rows = findings.filter((f) => f.project_id === params[0] && f.scan_id === params[1]);
      const n = (s) => rows.filter((f) => f.severity === s).length;
      return { rows: [{ total: rows.length, high: n("HIGH"), medium: n("MEDIUM"), low: n("LOW"), informational: n("INFORMATIONAL"), fingerprints: new Set(rows.map((f) => f.finding_fingerprint)).size }] };
    }
    if (sql.startsWith("UPDATE dast_scans SET status='COMPLETED'")) { const s = scans.find((x) => x.id === params[5]); Object.assign(s, { status: "COMPLETED", total_findings: params[0], high: params[1], medium: params[2], low: params[3], informational: params[4] }); return { rows: [{ id: s.id }], rowCount: 1 }; }
    throw new Error(`unexpected SQL in dastDb: ${sql.slice(0, 80)}`);
  };
  return { pool: { query, connect: async () => ({ query, release() {} }) }, scans, findings, projectId, executionId, stagingUrl };
}

const SAST_FINDINGS = [
  { rule: "python.sql-injection", cwe_id: 89, severity: "CRITICAL", message: "SQL query built from user input", file_path: "app.py", line_number: 2, confidence: 0.93 },
  { rule: "js.reflected-xss", cwe_id: 79, severity: "HIGH", message: "User input reflected in response", file_path: "src/server.js", line_number: 1, confidence: 0.71 },
  { rule: "js.reflected-xss", cwe_id: 79, severity: "HIGH", message: "User input reflected in response", file_path: "src/server.js", line_number: 1, confidence: 0.70 },
];
const DAST_FINDINGS = (base) => [
  { alert: "Reflected XSS", attack_type: "xss", severity: "HIGH", endpoint: `${base}/search`, method: "get", param: "q", request_payload: "<script>alert(1)</script>", response_details: "payload reflected", cwe_id: 79, solution: "Encode output", confidence: 0.88 },
  { alert: "Missing CSP header", attack_type: "headers", severity: "LOW", endpoint: `${base}/`, method: "GET", param: "", request_payload: "", response_details: "", cwe_id: 693, solution: "Set Content-Security-Policy", confidence: 0.99 },
];

// ---- flags ----
test("engine flags default to ml; sonar and zap are an explicit legacy opt-in; anything else is rejected", () =>
  withEnv({ SAST_ENGINE: undefined, DAST_ENGINE: undefined }, async () => {
    assert.equal(engines.sastEngine(), "ml");
    assert.equal(engines.dastEngine(), "ml");
    assert.deepEqual([engines.DEFAULT_SAST_ENGINE, engines.DEFAULT_DAST_ENGINE], ["ml", "ml"]);
    process.env.SAST_ENGINE = "  "; process.env.DAST_ENGINE = "";
    assert.deepEqual([engines.sastEngine(), engines.dastEngine()], ["ml", "ml"], "blank flags mean the ML default");
    process.env.SAST_ENGINE = " ML "; process.env.DAST_ENGINE = "ml";
    assert.deepEqual([engines.sastEngine(), engines.dastEngine()], ["ml", "ml"]);
    process.env.SAST_ENGINE = " Sonar "; process.env.DAST_ENGINE = "zap";
    assert.deepEqual([engines.sastEngine(), engines.dastEngine()], ["sonar", "zap"]);
    assert.ok(engines.isLegacyEngine("sonar") && engines.isLegacyEngine("zap") && !engines.isLegacyEngine("ml"));
    process.env.SAST_ENGINE = "semgrep";
    assert.throws(() => engines.sastEngine(), /SAST_ENGINE=semgrep is not supported; use ml or sonar \(legacy, benchmark only\)/);
    process.env.DAST_ENGINE = "burp";
    assert.throws(() => engines.dastEngine(), /DAST_ENGINE=burp is not supported; use ml or zap \(legacy, benchmark only\)/);
  }));

test("ML SAST client timeout defaults to 1,800 s (ml-sast v3 runs CodeBERT on CPU); ML_SAST_TIMEOUT_MS overrides it", () =>
  withEnv({ ML_SAST_TIMEOUT_MS: undefined, ML_SAST_URL: "http://127.0.0.1:8001" }, async () => {
    assert.equal(createMlSastClient().timeoutMs, 1800000);
    process.env.ML_SAST_TIMEOUT_MS = "600000";
    assert.equal(createMlSastClient().timeoutMs, 600000);
  }));

test("untrained models are refused unless ML_ALLOW_UNTRAINED=true", () =>
  withEnv({ ML_ALLOW_UNTRAINED: undefined }, async () => {
    const info = { name: "ml-sast", version: "untrained", sha256: null, status: "untrained" };
    assert.throws(() => engines.requireUsableModel(info, "ML SAST"), (e) => e.code === "ML_MODEL_UNTRAINED" && /refusing to report a clean scan/.test(e.message));
    process.env.ML_ALLOW_UNTRAINED = "true";
    assert.equal(engines.requireUsableModel(info, "ML SAST"), info);
    assert.equal(engines.toolProvenance({ ...info, sha256: SHA, version: "2.1.0" }).tool, `ml-sast 2.1.0 sha256:${SHA}`);
  }));

// ---- clients ----
test("clients read ML_SAST_URL / ML_DAST_URL and report a missing URL clearly", () =>
  withEnv({ ML_SAST_URL: undefined, ML_DAST_URL: "http://ml-dast:8002/" }, async () => {
    assert.throws(() => createMlSastClient(), /ML_SAST_URL is not set/);
    assert.equal(createMlDastClient().url, "http://ml-dast:8002");
    assert.throws(() => createMlSastClient({ url: "ftp://x" }), /ML_SAST_URL must be an http\(s\) URL/);
  }));

test("unreachable ML service fails fast with the URL and cause", async () => {
  const url = await closedPortUrl();
  const started = Date.now();
  await assert.rejects(createMlSastClient({ url, timeoutMs: 5000 }).modelInfo(), (e) => e.code === "ML_SERVICE_UNREACHABLE" && e.message.includes(`ML SAST service at ${url} is unreachable (ECONNREFUSED)`));
  await assert.rejects(createMlDastClient({ url, timeoutMs: 5000 }).scan({ baseUrl: "http://x", maxPages: 1, maxRequests: 1 }), /ML DAST service at .* is unreachable/);
  assert.ok(Date.now() - started < 3000);
});

test("a hanging ML service times out instead of hanging the stage", async () => {
  const svc = await mockService({ info: TRAINED("ml-sast"), hang: true });
  const started = Date.now();
  try {
    await assert.rejects(createMlSastClient({ url: svc.url, timeoutMs: 300 }).modelInfo(), (e) => e.code === "ML_SERVICE_TIMEOUT" && /did not respond within 0s|did not respond within/.test(e.message));
    assert.ok(Date.now() - started < 3000, "timeout must bound the call");
  } finally { await svc.close(); }
});

test("HTTP errors and malformed findings are rejected with clear messages", async () => {
  const failing = await mockService({ info: TRAINED("ml-sast"), scanStatus: 500 });
  const bogus = await mockService({ info: TRAINED("ml-sast"), findings: [{ ...SAST_FINDINGS[0], severity: "SEVERE" }] });
  const foreign = await mockService({ info: TRAINED("ml-sast"), findings: [{ ...SAST_FINDINGS[0], file_path: "/etc/passwd" }] });
  const noSha = await mockService({ info: { ...TRAINED("ml-sast"), sha256: "" } });
  const files = [{ path: "app.py", content: "x" }];
  try {
    await assert.rejects(createMlSastClient({ url: failing.url }).scan(files), /returned HTTP 500: model scan failed: RuntimeError/);
    await assert.rejects(createMlSastClient({ url: bogus.url }).scan(files), /findings\[0\]\.severity "SEVERE" is not CRITICAL\|HIGH\|MEDIUM\|LOW\|INFO/);
    await assert.rejects(createMlSastClient({ url: foreign.url }).scan(files), /file_path "\/etc\/passwd" was not submitted/);
    await assert.rejects(createMlSastClient({ url: noSha.url }).modelInfo(), /a trained model must report its SHA-256/);
  } finally { await Promise.all([failing, bogus, foreign, noSha].map((s) => s.close())); }
});

// ---- SAST persistence + gate ----
test("source collection sends only Python/Node sources and skips vendored dirs", () => {
  const dir = sourceTree();
  try {
    const { files } = collectSourceFiles(dir);
    assert.deepEqual(files.map((f) => f.path), ["app.py", "src/server.js"]);
    assert.throws(() => collectSourceFiles(dir, { maxFiles: 1, maxFileBytes: 1e6, maxTotalBytes: 1e9 }), /exceeds the ML SAST input limit/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("ML SAST persists findings into scan_results with the Sonar row shape, provenance, and the gate counts them", async () => {
  const svc = await mockService({ info: TRAINED("ml-sast-codebert"), findings: SAST_FINDINGS });
  const dir = sourceTree();
  const db = sastDb();
  try {
    const out = await runMlSast({ pool: db.pool, projectId: 11, scanHistoryId: 49, cloneTarget: dir, provenance: null, coerceIssueRow, client: createMlSastClient({ url: svc.url }) });
    const scanReq = svc.requests.find((r) => r.url === "/scan");
    assert.deepEqual(scanReq.body.files.map((f) => f.path), ["app.py", "src/server.js"]);
    assert.deepEqual(out.summary, { critical: 1, high: 1, medium: 0, low: 0, total: 2 }, "duplicate model output collapses to one row");
    assert.equal(db.scan.status, "COMPLETED");
    assert.equal(db.scan.sast_details_linked, true);
    assert.deepEqual(db.results.map(({ rule, severity, file_path, line_number, issue_type, hotspot_review }) => ({ rule, severity, file_path, line_number, issue_type, hotspot_review })), [
      { rule: "ml:python.sql-injection:CWE-89", severity: "CRITICAL", file_path: "app.py", line_number: 2, issue_type: "VULNERABILITY", hotspot_review: "NOT_APPLICABLE" },
      { rule: "ml:js.reflected-xss:CWE-79", severity: "HIGH", file_path: "src/server.js", line_number: 1, issue_type: "VULNERABILITY", hotspot_review: "NOT_APPLICABLE" },
    ]);
    assert.equal(db.scan.scan_engine, "ml");
    assert.equal(db.scan.tool_provenance.tool, `ml-sast-codebert 1.0.0 sha256:${SHA}`);
    assert.equal(db.scan.tool_provenance.model.sha256, SHA);
    assert.equal(db.scan.tool_provenance.files, 2);
    assert.match(db.scan.tool_provenance.inputSha256, /^[a-f0-9]{64}$/);

    const gate = await gateOver(db.scan, db.results);
    assert.equal(gate.evidenceFound, true);
    assert.equal(gate.evidenceConsistent, true);
    assert.equal(gate.hasCritical, true);
    assert.equal(gate.hasHigh, true);

    const normalized = normalize("SAST", db.results[0], { project_id: 11, scan_id: 49, detailTable: "scan_results", mode: "SAST" });
    assert.equal(normalized.severity, "CRITICAL");
    assert.equal(normalized.location, "app.py:2");
    assert.deepEqual(normalized.references, ["CWE-89"]);
    assert.match(normalized.fingerprint, /^[a-f0-9]{64}$/);
  } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test("ML SAST with zero findings passes the gate with consistent evidence", async () => {
  const svc = await mockService({ info: TRAINED("ml-sast"), findings: [] });
  const dir = sourceTree();
  const db = sastDb();
  try {
    await runMlSast({ pool: db.pool, projectId: 11, scanHistoryId: 49, cloneTarget: dir, coerceIssueRow, client: createMlSastClient({ url: svc.url }) });
    const gate = await gateOver(db.scan, db.results);
    assert.deepEqual([gate.evidenceConsistent, gate.hasCritical, gate.hasHigh, gate.requiresReview], [true, false, false, false]);
  } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test("ML SAST refuses untrained models, provenance-bound runs, and repos without Python/Node sources", () =>
  withEnv({ ML_ALLOW_UNTRAINED: undefined }, async () => {
    const svc = await mockService({ info: UNTRAINED("ml-sast") });
    const dir = sourceTree();
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-empty-"));
    try {
      const client = createMlSastClient({ url: svc.url });
      await assert.rejects(runMlSast({ pool: sastDb().pool, projectId: 11, scanHistoryId: 49, cloneTarget: dir, coerceIssueRow, client }), /model is untrained/);
      assert.equal(svc.requests.some((r) => r.url === "/scan"), false, "nothing is scanned with an untrained model");
      await assert.rejects(runMlSast({ pool: sastDb().pool, projectId: 11, scanHistoryId: 49, cloneTarget: dir, provenance: { artifact: { sha256: SHA } }, coerceIssueRow, client }), (e) => e.code === "ML_ENGINE_PROVENANCE_UNSUPPORTED");
      process.env.ML_ALLOW_UNTRAINED = "true";
      await assert.rejects(runMlSast({ pool: sastDb().pool, projectId: 11, scanHistoryId: 49, cloneTarget: empty, coerceIssueRow, client }), /No Python or Node\.js source files found/);
      const db = sastDb();
      await runMlSast({ pool: db.pool, projectId: 11, scanHistoryId: 49, cloneTarget: dir, coerceIssueRow, client });
      assert.equal(db.scan.tool_provenance.tool, "ml-sast untrained sha256:untrained");
    } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(empty, { recursive: true, force: true }); }
  }));

test("toIssues keeps an existing CWE in the rule and maps findings to VULNERABILITY issues", () => {
  const [issue] = toIssues([{ rule: "CWE-78 shell injection", cwe_id: 78, severity: "HIGH", message: "m", file_path: "a.py", line_number: null, confidence: 0.5 }]);
  assert.deepEqual([issue.rule, issue.type, issue.component, issue.line], ["ml:CWE-78 shell injection", "VULNERABILITY", "a.py", null]);
  assert.deepEqual(coerceIssueRow(issue, 3), [3, "ml:CWE-78 shell injection", "HIGH", "m", "a.py", null]);
});

// ---- DAST persistence ----
test("ML DAST persists findings into dast_findings with ZAP-compatible fingerprints and model provenance", async () => {
  const db = dastDb();
  const svc = await mockService({ info: TRAINED("ml-dast-gbm"), findings: [...DAST_FINDINGS(db.stagingUrl), DAST_FINDINGS(db.stagingUrl)[0]] });
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  try {
    const out = await runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url: svc.url }), maxPages: 7, maxRequests: 70 });
    assert.deepEqual(svc.requests.find((r) => r.url === "/scan").body, { baseUrl: db.stagingUrl, maxPages: 7, maxRequests: 70 });
    assert.deepEqual(out.summary, { total: 2, high: 1, medium: 0, low: 1, informational: 0 });
    const [scan] = db.scans;
    assert.deepEqual([scan.status, scan.scan_mode, scan.pipeline_execution_id, scan.total_findings, scan.high, scan.low], ["COMPLETED", "BASELINE", 23, 2, 1, 1]);
    assert.deepEqual([scan.policy_name, scan.policy_version, scan.scan_engine], ["ml-dast-gbm", "1.0.0", "ml"]);
    assert.equal(scan.tool_provenance.tool, `ml-dast-gbm 1.0.0 sha256:${SHA}`);
    assert.equal(scan.target_authorization.type, "verified_staging_deployment");
    assert.equal(db.findings.length, 2);
    const xss = db.findings[0];
    assert.equal(xss.method, "GET");
    assert.equal(xss.cwe_id, 79);
    const { finding_fingerprint, id, scan_id, project_id, ...fields } = xss;
    assert.equal(finding_fingerprint, fingerprint(fields), "same fingerprint function as the ZAP baseline");
    const normalized = normalize("DAST", xss, { project_id: 11, scan_id: scan.id, detailTable: "dast_findings", mode: "BASELINE" });
    assert.deepEqual([normalized.source, normalized.severity, normalized.references[0]], ["DAST", "HIGH", "CWE-79"]);
  } finally { stageProvenance.binding = binding; await svc.close(); }
});

test("ML DAST only scans the verified staging target and records failures on the scan row", async () => {
  const db = dastDb();
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  const url = await closedPortUrl();
  try {
    await assert.rejects(runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: "http://evil.example", userId: 3, client: createMlDastClient({ url }) }), /not the verified staging deployment/);
    assert.equal(db.scans.length, 0);
    await assert.rejects(runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url }) }), /ML DAST service at .* is unreachable/);
    assert.equal(db.scans[0].status, "FAILED");
    assert.match(db.scans[0].failure_reason, /unreachable \(ECONNREFUSED\)/);
    stageProvenance.binding = async () => ({ commit_sha: "c".repeat(40) });
    await assert.rejects(runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url }) }), (e) => e.code === "ML_ENGINE_PROVENANCE_UNSUPPORTED");
  } finally { stageProvenance.binding = binding; }
});

test("ML DAST seed config: paths and OpenAPI URL must stay on the staging target", () => {
  const target = "http://192.168.49.2:31281";
  assert.deepEqual(seedConfig(target, { seedPaths: " /users?id=1, /search?q=x ,,/users?id=1", openapiUrl: "/openapi.json" }),
    { seedPaths: ["/users?id=1", "/search?q=x"], openapiUrl: "http://192.168.49.2:31281/openapi.json" });
  assert.deepEqual(seedConfig(target, { seedPaths: "", openapiUrl: "" }), { seedPaths: [], openapiUrl: null });
  assert.equal(seedConfig(target, { openapiUrl: "http://192.168.49.2:31281/v3/api-docs" }).openapiUrl, "http://192.168.49.2:31281/v3/api-docs");
  for (const bad of ["http://evil.example/x", "//evil.example/x", "users", "/" + "a".repeat(600)]) {
    assert.throws(() => seedConfig(target, { seedPaths: bad }), (e) => e.code === "ML_DAST_SEED_INVALID" && e.status === 400, bad);
  }
  assert.throws(() => seedConfig(target, { seedPaths: Array.from({ length: 51 }, (_, i) => `/p${i}`) }), /at most 50/);
  for (const bad of ["http://evil.example/openapi.json", "//evil.example/openapi.json", "http://192.168.49.2:8443/openapi.json", "https://192.168.49.2:31281/openapi.json"]) {
    assert.throws(() => seedConfig(target, { openapiUrl: bad }), (e) => e.code === "ML_DAST_SEED_INVALID", bad);
  }
});

test("ML DAST sends configured seeds to ml-dast and records them and the crawl coverage", async () => {
  const coverage = { pages: 3, points_found: 4, points_probed: 4, requests: 180, stopped: null };
  const svc = await mockService({ info: TRAINED("ml-dast-lr"), findings: [], coverage });
  const db = dastDb();
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  try {
    await withEnv({ ML_DAST_SEED_PATHS: "/users?id=1,/search?q=x", ML_DAST_OPENAPI_URL: "/openapi.json" }, async () => {
      const out = await runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url: svc.url }), maxPages: 7, maxRequests: 70 });
      assert.deepEqual(svc.requests.find((r) => r.url === "/scan").body, { baseUrl: db.stagingUrl, maxPages: 7, maxRequests: 70,
        seedPaths: ["/users?id=1", "/search?q=x"], openapiUrl: `${db.stagingUrl}/openapi.json` });
      assert.deepEqual(out.coverage, coverage);
      const [scan] = db.scans;
      assert.equal(scan.status, "COMPLETED");
      assert.deepEqual(scan.tool_provenance.seedPaths, ["/users?id=1", "/search?q=x"]);
      assert.equal(scan.tool_provenance.openapiUrl, `${db.stagingUrl}/openapi.json`);
      assert.deepEqual(scan.tool_provenance.coverage, coverage);
    });
    await withEnv({ ML_DAST_SEED_PATHS: "http://evil.example/x", ML_DAST_OPENAPI_URL: undefined }, async () => {
      const before = svc.requests.length;
      await assert.rejects(runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url: svc.url }) }), (e) => e.code === "ML_DAST_SEED_INVALID");
      assert.equal(db.scans.length, 1, "no scan row for an invalid seed configuration");
      assert.equal(svc.requests.length, before, "ml-dast is not called");
    });
  } finally { stageProvenance.binding = binding; await svc.close(); }
});

// ---- ml-dast v2 classes: rule-based CWE-78/22/601 and passive checks ----
const V2_FINDINGS = [
  { alert: "Remote OS Command Injection", attack_type: "os_command_injection", severity: "HIGH", endpoint: "http://192.168.49.2:31281/ping", method: "GET", param: "host", request_payload: ";echo cs1$((7*191))", response_details: "[rule-based] shell computed cs1$((7*191)) -> cs11337", cwe_id: 78, solution: "Use an argument list.", confidence: 1 },
  { alert: "Path Traversal", attack_type: "path_traversal", severity: "HIGH", endpoint: "http://192.168.49.2:31281/download", method: "GET", param: "file", request_payload: "../../etc/passwd", response_details: "[rule-based] /etc/passwd content", cwe_id: 22, solution: "Contain paths.", confidence: 1 },
  { alert: "External Redirect", attack_type: "open_redirect", severity: "MEDIUM", endpoint: "http://192.168.49.2:31281/next", method: "GET", param: "next", request_payload: "//cs1.invalid/", response_details: "[rule-based] 302 to //cs1.invalid/", cwe_id: 601, solution: "Allowlist redirects.", confidence: 1 },
  { alert: "Content Security Policy (CSP) Header Not Set", attack_type: "passive_missing_csp", severity: "LOW", endpoint: "http://192.168.49.2:31281", method: "GET", param: "", request_payload: "", response_details: "[rule-based passive check] 3 of 3 HTML responses", cwe_id: 693, solution: "Send a CSP.", confidence: 1 },
  { alert: "X-Content-Type-Options Header Missing", attack_type: "passive_missing_nosniff", severity: "INFORMATIONAL", endpoint: "http://192.168.49.2:31281", method: "GET", param: "", request_payload: "", response_details: "[rule-based passive check] missing", cwe_id: 693, solution: "nosniff", confidence: 1 },
  { alert: "Cookie without SameSite Attribute", attack_type: "passive_cookie_no_samesite", severity: "LOW", endpoint: "http://192.168.49.2:31281", method: "GET", param: "", request_payload: "", response_details: "[rule-based passive check] cookie 'sid'", cwe_id: 1275, solution: "SameSite=Lax", confidence: 1 },
];

test("ML DAST v2 classes persist and normalize: rule findings are vulnerabilities, passive checks LOW/INFO misconfigurations", async () => {
  const svc = await mockService({ info: TRAINED("ml-dast-lr"), findings: V2_FINDINGS });
  const db = dastDb();
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  try {
    const out = await runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url: svc.url }) });
    assert.deepEqual(out.summary, { total: 6, high: 2, medium: 1, low: 2, informational: 1 });
    const scanRow = db.scans[0];
    const byType = Object.fromEntries(db.findings.map((f) => [f.attack_type, normalize("DAST", f, { project_id: 11, scan_id: scanRow.id, detailTable: "dast_findings", mode: "BASELINE" })]));
    assert.deepEqual([byType.os_command_injection.severity, byType.os_command_injection.classification, byType.os_command_injection.references[0]], ["HIGH", "VULNERABILITY", "CWE-78"]);
    assert.ok(byType.os_command_injection.mappings.some((m) => m.id === "A03:2021"), "CWE-78 maps to OWASP A03:2021 Injection");
    assert.ok(byType.path_traversal.mappings.some((m) => m.id === "A01:2021"), "CWE-22 maps to A01:2021");
    assert.ok(byType.open_redirect.mappings.some((m) => m.id === "A01:2021"), "CWE-601 maps to A01:2021");
    for (const t of ["passive_missing_csp", "passive_missing_nosniff", "passive_cookie_no_samesite"]) {
      assert.equal(byType[t].classification, "MISCONFIGURATION", t);
      assert.ok(["LOW", "INFO"].includes(byType[t].severity), t);
    }
    assert.equal(byType.passive_missing_nosniff.severity, "INFO");
    assert.ok(db.findings.filter((f) => f.cwe_id === 78 || f.cwe_id === 22 || f.cwe_id === 601).every((f) => f.response_details.startsWith("[rule-based]")));
  } finally { stageProvenance.binding = binding; await svc.close(); }
});

// ---- ml-dast v3 classes: stored XSS (rule) and the CSRF heuristic ----
const V3_FINDINGS = [
  { alert: "Cross Site Scripting (Persistent)", attack_type: "stored_xss", severity: "HIGH", endpoint: "http://192.168.49.2:31281/guestbook", method: "POST", param: "message", request_payload: "cs1'\"<i>cs1</i>", response_details: "[rule-based] marker submitted to POST /guestbook [message] came back unescaped in a later page: /guestbook", cwe_id: 79, solution: "Encode stored values.", confidence: 1, engine: "rule" },
  { alert: "Absence of Anti-CSRF Tokens (heuristic)", attack_type: "csrf_heuristic", severity: "LOW", endpoint: "http://192.168.49.2:31281/settings", method: "POST", param: "", request_payload: "", response_details: "[rule-based heuristic, medium confidence] POST form on /settings has no anti-CSRF token field and session cookie sid has no SameSite=Lax/Strict", cwe_id: 352, solution: "Add a token.", confidence: 0.5, engine: "rule" },
];

test("ML DAST v3 classes: stored XSS is a HIGH vulnerability, the CSRF heuristic a LOW review item", async () => {
  const svc = await mockService({ info: TRAINED("ml-dast-lr"), findings: V3_FINDINGS });
  const db = dastDb();
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  try {
    const out = await runMlBaselineScan({ pool: db.pool, projectId: 11, executionId: 23, targetUrl: db.stagingUrl, userId: 3, client: createMlDastClient({ url: svc.url }) });
    assert.deepEqual(out.summary, { total: 2, high: 1, medium: 0, low: 1, informational: 0 });
    const scanRow = db.scans[0];
    const by = Object.fromEntries(db.findings.map((f) => [f.attack_type, normalize("DAST", f, { project_id: 11, scan_id: scanRow.id, detailTable: "dast_findings", mode: "BASELINE" })]));
    assert.deepEqual([by.stored_xss.severity, by.stored_xss.classification, by.stored_xss.references[0]], ["HIGH", "VULNERABILITY", "CWE-79"]);
    assert.ok(by.stored_xss.mappings.some((m) => m.id === "A03:2021"), "stored XSS maps to OWASP A03:2021 like reflected XSS");
    assert.deepEqual([by.csrf_heuristic.severity, by.csrf_heuristic.classification, by.csrf_heuristic.references[0]], ["LOW", "HOTSPOT_REVIEW", "CWE-352"]);
  } finally { stageProvenance.binding = binding; await svc.close(); }
});

test("passive checks and the CSRF heuristic are clamped to LOW/INFO whatever severity arrives", () => {
  const scan = { project_id: 11, scan_id: 1, detailTable: "dast_findings", mode: "BASELINE" };
  for (const [attack, sev] of [["csrf_heuristic", "HIGH"], ["csrf_heuristic", "CRITICAL"], ["passive_missing_csp", "MEDIUM"], ["passive_cookie_no_httponly", "HIGH"]]) {
    assert.equal(normalize("DAST", { id: 1, alert: "x", attack_type: attack, severity: sev, endpoint: "http://h/", method: "GET" }, scan).severity, "LOW", `${attack} ${sev}`);
  }
  assert.equal(normalize("DAST", { id: 2, alert: "x", attack_type: "passive_missing_nosniff", severity: "INFORMATIONAL", endpoint: "http://h/" }, scan).severity, "INFO");
  assert.equal(normalize("DAST", { id: 3, alert: "x", attack_type: "stored_xss", severity: "HIGH", endpoint: "http://h/" }, scan).severity, "HIGH", "only passive/heuristic are clamped");
});

test("compliance: a CSRF heuristic (HOTSPOT_REVIEW) is not an unresolved vulnerability", () => {
  const src = require("fs").readFileSync(require.resolve("../services/governance/complianceResult"), "utf8");
  assert.match(src, /!\['HOTSPOT_REVIEW','UNCLASSIFIED_REVIEW'\]\.includes\(f\.classification\)/);
});

// The static-stage gate (checkCriticalFindings: SAST, Dependency, IaC) never reads DAST rows. DAST has its own gate, checkDastGate
// (services/dastGate.js, tests in dast-gate.test.js): confirmed active findings at HIGH/CRITICAL block, passive/heuristic/coverage rows never do.
test("security gate: checkCriticalFindings (the static-stage gate) makes no DAST query for DAST or ACTIVE_DAST", async () => {
  const { checkCriticalFindings } = require("../services/orchestrator");
  const db = require("../db");
  const calls = [];
  const realQuery = db.query;
  // the DAST stages are not gated by this function: no query is made (the DAST gate is checkDastGate)
  db.query = async (...a) => { calls.push(a); return { rows: [{ critical: 5, high: 9 }] }; };
  try {
    for (const stage of ["DAST", "ACTIVE_DAST"]) {
      assert.deepEqual(await checkCriticalFindings(11, 23, stage), { evidenceFound: true, hasCritical: false, evidenceConsistent: true }, stage);
    }
    assert.equal(calls.length, 0, "checkCriticalFindings never reads DAST findings");
  } finally { db.query = realQuery; }
});

test("security gate: checkCriticalFindings gates only SAST, Dependency and IaC", async () => {
  const { checkCriticalFindings } = require("../services/orchestrator");
  const gate = await checkCriticalFindings(11, 23, "DAST");
  assert.deepEqual(gate, { evidenceFound: true, hasCritical: false, evidenceConsistent: true });
});

// ---- routes: the flag default keeps the old engine ----
const dbPath = require.resolve("../db");
let routePool = { query: async () => ({ rows: [] }) };
require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: { query: (...a) => routePool.query(...a), connect: (...a) => routePool.connect(...a) } };

function handlerOf(router, routePath) {
  const layer = router.stack.find((l) => l.route?.path === routePath && l.route.methods.post);
  return layer.route.stack.at(-1).handle;
}
async function invoke(handler, projectId) {
  const res = { statusCode: 200, headersSent: false, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; this.headersSent = true; return this; }, set() { return this; } };
  await handler({ params: { projectId: String(projectId) }, user: { id: 3 }, body: {} }, res);
  return res;
}

const zapCalls = [];
const dastScanner = require("../services/dastBaselineScanner");
dastScanner.runBaselineScan = async (args) => { zapCalls.push(args); return { scanId: 1, summary: { total: 0 }, total: 0, scanMode: "BASELINE" }; };
const dastHandler = handlerOf(require("../routes/dast"), "/scan/:projectId");

test("DAST route: the default engine is ml-dast; unreachable, failing or unconfigured ml-dast fails the stage and never falls back to ZAP", async () => {
  const binding = stageProvenance.binding;
  stageProvenance.binding = async () => null;
  const route = () => {
    const db = dastDb({ stagingUrl: "http://owner.example" });
    routePool = { query: async (sql, p) => (sql.startsWith("SELECT id,target_url FROM projects") ? { rows: [{ id: 11, target_url: "http://owner.example" }] } : db.pool.query(sql, p)), connect: db.pool.connect };
    return db;
  };
  const zapBefore = zapCalls.length;
  try {
    const svc = await mockService({ info: TRAINED("ml-dast"), findings: [] });
    await withEnv({ DAST_ENGINE: undefined, ML_DAST_URL: svc.url }, async () => {
      const db = route();
      const res = await invoke(dastHandler, 11);
      assert.equal(res.statusCode, 200, JSON.stringify(res.body));
      assert.equal(db.scans.length, 1);
      assert.equal(db.scans[0].status, "COMPLETED");
      assert.equal(db.scans[0].policy_name, "ml-dast", "the stored record names the ML model");
      assert.equal(db.scans[0].tool_provenance.model.sha256, SHA);
    }).finally(() => svc.close());

    const url = await closedPortUrl();
    await withEnv({ DAST_ENGINE: undefined, ML_DAST_URL: url }, async () => {
      const db = route();
      const started = Date.now();
      const res = await invoke(dastHandler, 11);
      assert.equal(res.statusCode, 502);
      assert.match(res.body.error, /ML DAST service at http:\/\/127\.0\.0\.1:\d+ is unreachable \(ECONNREFUSED\)\. Start the service; the stage does not fall back to another engine\./);
      assert.equal(db.scans[0].status, "FAILED");
      assert.ok(Date.now() - started < 3000);
    });

    const failing = await mockService({ info: TRAINED("ml-dast"), scanStatus: 500 });
    await withEnv({ DAST_ENGINE: undefined, ML_DAST_URL: failing.url }, async () => {
      const db = route();
      const res = await invoke(dastHandler, 11);
      assert.equal(res.statusCode, 502);
      assert.match(res.body.error, /ML DAST service at http:\/\/127\.0\.0\.1:\d+ returned HTTP 500: model scan failed/);
      assert.equal(db.scans[0].status, "FAILED");
    }).finally(() => failing.close());

    await withEnv({ DAST_ENGINE: undefined, ML_DAST_URL: undefined }, async () => {
      route();
      const res = await invoke(dastHandler, 11);
      assert.equal(res.statusCode, 500);
      assert.match(res.body.error, /ML_DAST_URL is not set; ml-dast cannot be reached/);
    });
    assert.equal(zapCalls.length, zapBefore, "ZAP is never called on the default engine, even when ml-dast fails");

    await withEnv({ DAST_ENGINE: "zap", ML_DAST_URL: undefined }, async () => {
      const db = route();
      const res = await invoke(dastHandler, 11);
      assert.equal(res.statusCode, 200, JSON.stringify(res.body));
      assert.equal(zapCalls.length, zapBefore + 1, "DAST_ENGINE=zap (legacy, benchmark only) still runs the ZAP baseline adapter");
      assert.equal(db.scans.length, 0, "ml-dast is not used when ZAP is selected");
    });
  } finally { stageProvenance.binding = binding; }
});

const sonarCalls = [];
const sastConfig = require("../routes/sast/config");
sastConfig.assertSonarReachable = async () => { sonarCalls.push(1); throw new Error("SONAR_PATH_TAKEN"); };
const sastPipeline = require("../routes/sast/pipeline");
sastPipeline.gitCloneAsync = async (_url, target) => { const src = sourceTree(); fs.cpSync(src, target, { recursive: true }); fs.rmSync(src, { recursive: true, force: true }); };
require("../services/staticStageFailure").save = () => "(test: not persisted)";
const metricsCalls = [];
require("../routes/sast/metrics").fetchSonarMetrics = async () => { metricsCalls.push(1); return { bugs: 0, vulnerabilities: 0 }; };
const sastHandler = handlerOf(require("../routes/sast"), "/scan/:projectId");
const sastGetHandler = (() => { const layer = require("../routes/sast").stack.find((l) => l.route?.path === "/:projectId" && l.route.methods.get); return layer.route.stack.at(-1).handle; })();

function sastRoutePool(db) {
  return { query: async (sql, p) => {
    if (sql.startsWith("SELECT * FROM projects")) return { rows: [{ id: 11, user_id: 3, repo_url: "https://github.com/example/app", is_private: false }] };
    if (sql.startsWith("SELECT id FROM scan_history WHERE project_id") || sql.startsWith("SELECT id FROM dependency_scans")) return { rows: [] };
    if (sql.startsWith("INSERT INTO scan_history")) { db.scan.status = "RUNNING"; db.scan.inserted_engine = p[2]; return { rows: [{ id: db.scan.id }] }; }
    if (sql.trim().startsWith("UPDATE scan_history SET status = 'FAILED'")) { db.scan.status = "FAILED"; return { rows: [] }; }
    return db.pool.query(sql, p);
  }, connect: db.pool.connect };
}

test("SAST route: the default engine is ml-sast with model provenance; unreachable or failing ml-sast fails the stage and never falls back to SonarQube", async () => {
  const cloneRoot = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-clone-"));
  const prepare = stageProvenance.prepare;
  stageProvenance.prepare = async () => null;
  const route = () => { const db = sastDb(); routePool = sastRoutePool(db); return db; };
  const sonarBefore = sonarCalls.length;
  try {
    const svc = await mockService({ info: TRAINED("ml-sast"), findings: SAST_FINDINGS });
    await withEnv({ SAST_ENGINE: undefined, ML_SAST_URL: svc.url, CLONE_DIR: cloneRoot }, async () => {
      const db = route();
      const res = await invoke(sastHandler, 11);
      assert.equal(res.statusCode, 200, JSON.stringify(res.body));
      assert.deepEqual([res.body.engine, res.body.summary.critical, res.body.summary.high, res.body.total], ["ml", 1, 1, 2]);
      assert.equal(res.body.tool, `ml-sast 1.0.0 sha256:${SHA}`);
      assert.equal(db.scan.status, "COMPLETED");
      assert.equal(db.scan.inserted_engine, "ml", "scan_history is created with scan_engine=ml");
      assert.equal(db.scan.scan_engine, "ml", "the stored record names the engine");
      assert.deepEqual([db.scan.tool_provenance.model.name, db.scan.tool_provenance.model.version, db.scan.tool_provenance.model.sha256], ["ml-sast", "1.0.0", SHA]);
    }).finally(() => svc.close());

    const url = await closedPortUrl();
    await withEnv({ SAST_ENGINE: undefined, ML_SAST_URL: url, CLONE_DIR: cloneRoot }, async () => {
      const db = route();
      const started = Date.now();
      const res = await invoke(sastHandler, 11);
      assert.equal(res.statusCode, 500);
      assert.match(res.body.error, /ML SAST service at http:\/\/127\.0\.0\.1:\d+ is unreachable \(ECONNREFUSED\)\. Start the service; the stage does not fall back to another engine\./);
      assert.equal(db.scan.status, "FAILED");
      assert.ok(Date.now() - started < 3000);
    });

    const failing = await mockService({ info: TRAINED("ml-sast"), scanStatus: 500 });
    await withEnv({ SAST_ENGINE: undefined, ML_SAST_URL: failing.url, CLONE_DIR: cloneRoot }, async () => {
      const db = route();
      const res = await invoke(sastHandler, 11);
      assert.equal(res.statusCode, 500);
      assert.match(res.body.error, /ML SAST service at http:\/\/127\.0\.0\.1:\d+ returned HTTP 500: model scan failed/);
      assert.equal(db.scan.status, "FAILED");
    }).finally(() => failing.close());
    assert.equal(sonarCalls.length, sonarBefore, "SonarQube is never contacted on the default engine, even when ml-sast fails");

    await withEnv({ SAST_ENGINE: "sonar", ML_SAST_URL: undefined, CLONE_DIR: cloneRoot }, async () => {
      const db = route();
      const res = await invoke(sastHandler, 11);
      assert.equal(sonarCalls.length, sonarBefore + 1, "SAST_ENGINE=sonar (legacy, benchmark only) still runs the SonarQube adapter");
      assert.equal(db.scan.inserted_engine, "sonar", "a legacy scan is stored with scan_engine=sonar");
      assert.equal(res.statusCode, 500);
      assert.match(res.body.error, /SONAR_PATH_TAKEN/);
    });
  } finally { stageProvenance.prepare = prepare; fs.rmSync(cloneRoot, { recursive: true, force: true }); }
});

test("SAST results API: the default engine never asks SonarQube for metrics; it reports the stored engine and model, and legacy rows stay legacy", async () => {
  const latest = { row: { scan_engine: "ml", model: { name: "ml-sast-v3-ensemble", version: "3.0.0", sha256: SHA, status: "trained" } } };
  routePool = { query: async (sql) => {
    if (sql.startsWith("SELECT id FROM projects")) return { rows: [{ id: 11 }] };
    if (sql.startsWith("SELECT status, started_at, completed_at FROM scan_history")) return { rows: [{ status: "COMPLETED", started_at: "2026-11-22T09:58:00Z", completed_at: "2026-11-22T10:00:00Z" }] };
    if (sql.startsWith("SELECT scan_engine, tool_provenance->'model' AS model FROM scan_history")) return { rows: latest.row ? [latest.row] : [] };
    if (sql.includes("FROM scan_results sr")) return { rows: [] };
    throw new Error(`unexpected SQL: ${sql.slice(0, 80)}`);
  } };
  const get = async () => {
    const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
    await sastGetHandler({ params: { projectId: "11" }, user: { id: 3 }, query: {} }, res);
    return res;
  };
  const before = metricsCalls.length;
  await withEnv({ SAST_ENGINE: undefined }, async () => {
    const res = await get();
    assert.equal(res.statusCode, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.engine, { name: "ml", legacy: false, model: { name: "ml-sast-v3-ensemble", version: "3.0.0", sha256: SHA } });
    assert.equal(res.body.sonarMetrics, null);
    latest.row = { scan_engine: null, model: null };
    const legacy = await get();
    assert.deepEqual(legacy.body.engine, { name: "sonar", legacy: true, model: null }, "a pre-ML row (NULL engine) is shown as SonarQube, not relabelled as ML");
  });
  assert.equal(metricsCalls.length, before, "no SonarQube metrics request on the default engine");
  await withEnv({ SAST_ENGINE: "sonar" }, async () => {
    const res = await get();
    assert.deepEqual(res.body.sonarMetrics, { bugs: 0, vulnerabilities: 0 });
    assert.equal(metricsCalls.length, before + 1, "SAST_ENGINE=sonar (legacy) still shows SonarQube metrics");
  });
});
