'use strict';
// Explicit opt-in (THREAT_MODEL_DB_TEST=1). Migration 033 twice, the pipeline runner (with a local copy instead of a
// git clone), status update from an execution's findings, the API and PDF, governance import (THREAT_MODEL source,
// excluded from default views and the score) and the IaC gate unaffected. Uses a temporary schema that is dropped.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });

const APP = {
  'requirements.txt': 'Flask==3.1.1\npsycopg2-binary==2.9.10\n',
  'app.py': "import os\nimport psycopg2\nfrom flask import Flask, request\napp = Flask(__name__)\n\ndef db():\n    return psycopg2.connect(host=os.environ.get('DB_HOST'), password=os.environ.get('DB_PASSWORD'), sslmode='require')\n\n@app.route('/users')\ndef users():\n    cur = db().cursor()\n    cur.execute(f\"SELECT * FROM users WHERE name = '{request.args.get('n')}'\")\n    return 'x'\n",
};

test('threat model against PostgreSQL: migration, runner, statuses, API, PDF, governance and gate', { skip: process.env.THREAT_MODEL_DB_TEST !== '1' }, async (t) => {
  const { Pool } = require('pg');
  const base = require('../db');
  const schema = `threat_test_${process.pid}_${Date.now()}`;
  const admin = await base.connect();
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-db-'));
  for (const [f, text] of Object.entries(APP)) fs.writeFileSync(path.join(repoDir, f), text);
  let db, server;
  const dbPath = require.resolve('../db');
  const cached = require.cache[dbPath].exports;
  try {
    await admin.query(`CREATE SCHEMA ${schema}`);
    db = new Pool({ ...base.options, password: base.options.password, connectionTimeoutMillis: 3000, options: `-c search_path=${schema},public -c timezone=UTC` });
    await db.query(fs.readFileSync(path.join(__dirname, '../../schema.sql'), 'utf8'));
    await db.query('CREATE TABLE pipeline_executions (LIKE public.pipeline_executions INCLUDING DEFAULTS)');
    await db.query('ALTER TABLE pipeline_executions ADD PRIMARY KEY (id)');
    for (const table of ['iac_scans', 'iac_findings', 'image_scans', 'image_vulnerabilities', 'dast_scans', 'dast_findings', 'deployment_history']) await db.query(`CREATE TABLE ${table} (LIKE public.${table} INCLUDING DEFAULTS)`);
    for (const col of ['scan_history_id INTEGER', 'issue_type TEXT', 'hotspot_review TEXT']) await db.query(`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS ${col}`);
    for (const col of ['pipeline_execution_id INTEGER', 'sast_details_linked BOOLEAN']) await db.query(`ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS ${col}`);
    await db.query('ALTER TABLE dependency_scans ADD COLUMN IF NOT EXISTS pipeline_execution_id INTEGER');
    await db.query('CREATE TABLE active_dast_executions (id INTEGER, project_id INTEGER, pipeline_execution_id INTEGER, status TEXT, result JSONB, duration_ms INTEGER, created_at TIMESTAMPTZ)');
    for (const m of ['017_governance.sql', '018_compliance_assessments.sql']) await db.query(fs.readFileSync(path.join(__dirname, '../migrations', m), 'utf8'));

    const migration = fs.readFileSync(path.join(__dirname, '../migrations/033_threat_model.sql'), 'utf8');
    await db.query(migration);
    await db.query(migration); // idempotent
    const tables = (await db.query("SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_name IN ('threat_models','threats') ORDER BY 1", [schema])).rows.map(r => r.table_name);
    assert.deepEqual(tables, ['threat_models', 'threats']);

    await db.query("INSERT INTO users (id, full_name, email, password_hash) VALUES (1, 'Owner', 'owner@example.test', 'x'), (2, 'Other', 'other@example.test', 'x')");
    await db.query("INSERT INTO projects (id, user_id, name, repo_url) VALUES (1, 1, 'Flask app', 'https://github.com/example/flask-app'), (2, 2, 'Other', 'https://github.com/example/other')");
    await db.query("INSERT INTO pipeline_executions (id, project_id, status, started_at) VALUES (50, 1, 'RUNNING', NOW())");

    require.cache[dbPath].exports = db;
    const store = require('../services/threatModel/store');
    const copy = async (_url, dir) => fs.cpSync(repoDir, dir, { recursive: true });

    await t.test('pipeline run stores a COMPLETED model with PENDING / NOT_COVERED threats', async () => {
      const r = await store.run(db, { projectId: 1, userId: 1, executionId: 50, trigger: 'pipeline', deps: { clone: copy } });
      assert.equal(r.status, 'COMPLETED');
      const row = (await db.query('SELECT * FROM threat_models WHERE id=$1', [r.id])).rows[0];
      assert.equal(row.architecture, 'two-tier'); assert.equal(row.pipeline_execution_id, 50); assert.ok(row.threat_count > 5);
      const statuses = (await db.query('SELECT DISTINCT status FROM threats WHERE threat_model_id=$1 ORDER BY 1', [r.id])).rows.map(x => x.status);
      assert.deepEqual(statuses, ['NOT_COVERED', 'PENDING']);
      const sqli = (await db.query("SELECT * FROM threats WHERE threat_model_id=$1 AND rule_id='TM-T-01'", [r.id])).rows[0];
      assert.deepEqual(sqli.stride, ['T', 'I']); assert.deepEqual(sqli.evidence[0], { file: 'app.py', line: 12, note: 'query built from strings' });
    });

    await t.test('a failing analysis is stored as SKIPPED with the reason and does not throw', async () => {
      const r = await store.run(db, { projectId: 1, userId: 1, executionId: 50, trigger: 'pipeline', deps: { clone: async () => { throw new Error('git clone failed: https://x-access-token:SECRET@github.com/a/b'); } } });
      assert.equal(r.status, 'SKIPPED');
      const row = (await db.query('SELECT status, error FROM threat_models WHERE id=$1', [r.id])).rows[0];
      assert.equal(row.status, 'SKIPPED'); assert.match(row.error, /git clone failed/); assert.ok(!row.error.includes('SECRET'), 'credentials redacted');
    });

    await t.test('after the run: CONFIRMED from a SAST finding, MITIGATED by the dependency scan', async () => {
      await db.query("INSERT INTO scan_history (id, project_id, scan_type, status, total_issues, pipeline_execution_id, sast_details_linked, completed_at) VALUES (7, 1, 'SAST', 'COMPLETED', 1, 50, TRUE, NOW())");
      await db.query("INSERT INTO scan_results (id, project_id, scan_history_id, rule, severity, message, file_path, line_number, issue_type) VALUES (70, 1, 7, 'ml-sast:CWE-89', 'HIGH', 'SQL injection', 'app.py', 12, 'VULNERABILITY')");
      await db.query("INSERT INTO dependency_scans (id, project_id, status, total_packages, pipeline_execution_id, completed_at) VALUES (8, 1, 'COMPLETED', 0, 50, NOW())");
      const summary = await store.updateStatuses(db, 1, 50);
      assert.equal(summary.statusExecutionId, 50);
      const rows = (await db.query("SELECT t.rule_id, t.status, t.linked_findings FROM threats t JOIN threat_models m ON m.id=t.threat_model_id WHERE m.pipeline_execution_id=50 AND m.status='COMPLETED'")).rows;
      const sqli = rows.find(r => r.rule_id === 'TM-T-01');
      assert.equal(sqli.status, 'CONFIRMED'); assert.equal(sqli.linked_findings[0].identity, 'ml-sast:CWE-89'); assert.equal(sqli.linked_findings[0].sourceRecordId, '70');
      assert.equal(rows.find(r => r.rule_id === 'TM-T-04').status, 'MITIGATED');
      assert.equal(rows.find(r => r.rule_id === 'TM-T-07').status, 'PENDING', 'DAST did not run');
      assert.equal(summary.byStatus.CONFIRMED, 1);
    });

    // API on the isolated pool.
    delete require.cache[require.resolve('../routes/threatModel')];
    const express = require('express');
    const app = express().use(express.json()).use('/api/threat-model', require('../routes/threatModel')).use('/api/governance', require('../routes/governance'));
    server = await new Promise(resolve => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    const url = `http://127.0.0.1:${server.address().port}/api`;
    const jwt = require('jsonwebtoken');
    const token = jwt.sign({ id: 1 }, process.env.JWT_SECRET), other = jwt.sign({ id: 2 }, process.env.JWT_SECRET);
    const get = (p, tok = token) => fetch(url + p, { headers: { Authorization: `Bearer ${tok}` } });

    await t.test('API: latest with filters, detail, history, owner only', async () => {
      assert.equal((await fetch(`${url}/threat-model/1/latest`)).status, 401);
      assert.equal((await get('/threat-model/1/latest', other)).status, 404);
      const all = await (await get('/threat-model/1/latest')).json();
      assert.equal(all.model.architecture, 'two-tier'); assert.equal(all.lastAttempt.status, 'SKIPPED');
      assert.ok(all.model.model.components.length && all.model.attackSurface.entries.length);
      const confirmed = await (await get('/threat-model/1/latest?status=CONFIRMED')).json();
      assert.deepEqual(confirmed.threats.map(x => x.ruleId), ['TM-T-01']);
      const spoof = await (await get('/threat-model/1/latest?stride=S')).json();
      assert.ok(spoof.threats.length && spoof.threats.every(x => x.stride.includes('S')));
      assert.equal((await get('/threat-model/1/latest?severity=bogus')).status, 400);
      const d = await (await get(`/threat-model/1/threats/${confirmed.threats[0].id}`)).json();
      assert.equal(d.threat.linkedFindings[0].source, 'SAST'); assert.equal(d.threat.component.kind, 'backend'); assert.deepEqual(d.threat.strideNames, ['Tampering', 'Information disclosure']);
      assert.equal((await get(`/threat-model/1/threats/${confirmed.threats[0].id}`, other)).status, 404);
      const h = await (await get('/threat-model/1/history')).json();
      assert.deepEqual(h.history.map(x => x.status), ['SKIPPED', 'COMPLETED']);
      const s = await (await get('/threat-model/summary')).json();
      assert.equal(s.projects.length, 1); assert.equal(s.totals.byStatus.CONFIRMED, 1);
    });

    await t.test('API: PDF report', async () => {
      const r = await get('/threat-model/1/report.pdf');
      assert.equal(r.status, 200); assert.equal(r.headers.get('content-type'), 'application/pdf');
      const buf = Buffer.from(await r.arrayBuffer());
      assert.equal(buf.subarray(0, 5).toString(), '%PDF-'); assert.ok(buf.length > 3000);
    });

    await t.test('governance: THREAT_MODEL source imported, listed only when selected, never in the score', async () => {
      const before = await (await get('/governance/summary')).json();
      const sync = await (await fetch(`${url}/governance/sync`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } })).json();
      assert.equal(sync.sources.find(s => s.source === 'THREAT_MODEL').state, 'AVAILABLE');
      const n = (await db.query("SELECT COUNT(*)::int AS n FROM governance_findings WHERE source='THREAT_MODEL'")).rows[0].n;
      assert.ok(n > 5);
      const after = await (await get('/governance/summary')).json();
      assert.equal(after.bySource.some(s => s.name === 'THREAT_MODEL'), false, 'default summary excludes modeled threats');
      const scanner = after.total;
      const only = await (await get('/governance/findings?source=THREAT_MODEL&pageSize=100')).json();
      assert.equal(only.total, n);
      assert.ok(only.findings.every(f => f.source === 'THREAT_MODEL' && f.classification === 'HOTSPOT_REVIEW'));
      assert.ok(only.findings.some(f => (f.mappings || []).some(m => m.id === 'A03:2021')), 'OWASP mapping from rule references');
      const scoped = await (await get('/governance/summary?source=THREAT_MODEL')).json();
      assert.equal(scoped.total, n);
      assert.equal(scoped.score.value, null, 'threats alone are never scored');
      assert.equal(after.score.value, 90, 'score from the one HIGH SAST finding only (100 - 10)');
      assert.equal(scanner, 1);
      assert.equal(before.total, 0);
    });

    await t.test('gate: CRITICAL threats do not block the IaC stage', async () => {
      await db.query("INSERT INTO iac_scans (id, project_id, pipeline_execution_id, status, total_findings, critical) VALUES (9, 1, 50, 'COMPLETED', 0, 0)");
      const crit = (await db.query("SELECT COUNT(*)::int AS n FROM threats WHERE project_id=1 AND severity IN ('CRITICAL','HIGH')")).rows[0].n;
      assert.ok(crit >= 1);
      delete require.cache[require.resolve('../services/orchestrator')];
      const { checkCriticalFindings } = require('../services/orchestrator');
      const gate = await checkCriticalFindings(1, 50, 'IaC');
      assert.equal(gate.evidenceFound, true); assert.equal(gate.hasCritical, false);
    });

    await t.test('migration 033 refuses invalid rows', async () => {
      const modelId = (await db.query("SELECT id FROM threat_models WHERE status='COMPLETED' LIMIT 1")).rows[0].id;
      const row = ['TM-X-01', 't', 'd', '{}', 'process', 'c', 'c', 'i', 'HIGH', 1, 1, 'm', 'PENDING', 'a'.repeat(64)];
      const sql = 'INSERT INTO threats (threat_model_id, project_id, rule_id, title, description, stride, element_type, component_id, component_name, impact, severity, likelihood_score, impact_score, mitigation, status, fingerprint) VALUES ($1, 1, $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)';
      await assert.rejects(db.query(sql, [modelId, ...row]), /threats_stride_check/);
      await assert.rejects(db.query(sql, [modelId, ...row.map((v, i) => (i === 3 ? '{S}' : i === 8 ? 'SEVERE' : v))]), /threats_severity_check/);
    });
  } finally {
    require.cache[dbPath].exports = cached;
    if (server) server.close();
    if (db) await db.end();
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => {});
    admin.release();
    await base.end();
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
