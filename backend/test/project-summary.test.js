'use strict';
// Dashboard summary (GET /api/projects/summary, services/projectSummary.js) and the Promote stage duration in the
// execution report. Mock database only.
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const path = require('node:path');
const { summary } = require('../services/projectSummary');
const R = require('../services/executionReport');

function db({ missing = [] } = {}) {
  const queries = [];
  return { queries, query: async (sql, p) => {
    queries.push({ sql, p });
    if (sql.startsWith('SELECT id, name, created_at FROM projects')) return { rows: p[0] === 5 ? [{ id: 1, name: 'shop' }, { id: 2, name: 'blog' }] : [] };
    if (sql.startsWith('SELECT DISTINCT ON (project_id) id, project_id')) return { rows: [{ id: 40, project_id: 1, status: 'NEEDS_FIX', triggered_by: 'push', started_at: new Date('2026-11-29T10:00:00Z'), completed_at: null, stages_completed: 'SAST,Dependency,IaC,Deploy', failure_reason: 'Needs fix: 1 problem' }] };
    if (sql.startsWith('SELECT id, project_id, status')) return { rows: [{ id: 40, project_id: 1, status: 'NEEDS_FIX', started_at: new Date('2026-11-29T10:00:00Z') }, { id: 39, project_id: 2, status: 'COMPLETED', started_at: new Date('2026-11-29T09:00:00Z') }] };
    if (sql.includes('FROM governance_findings')) { if (missing.includes('governance_findings')) throw Object.assign(new Error('x'), { code: '42P01' }); return { rows: [{ project_id: 1, severity: 'CRITICAL', n: 2 }, { project_id: 1, severity: 'UNKNOWN', n: 1 }] }; }
    if (sql.includes('FROM auto_deployments')) { if (missing.includes('auto_deployments')) throw Object.assign(new Error('x'), { code: '42P01' }); return { rows: [{ project_id: 1, status: 'ACTIVE', live_url: null, expires_at: new Date('2026-11-29T18:00:00Z'), health_status: null, health_checked_at: null, shared_env: 'running' }, { project_id: 2, status: 'DESTROYED', live_url: 'javascript:alert(1)' }] }; }
    throw new Error(sql);
  } };
}

test('summary: latest run, open findings and deployment per project in one call; unsafe URLs dropped; pending never empty', async () => {
  const s = await summary(db(), 5, { now: new Date('2026-11-29T12:00:00Z') });
  const [shop, blog] = s.projects;
  assert.deepEqual([shop.latestRun.id, shop.latestRun.status, shop.latestRun.stagesCompleted], [40, 'NEEDS_FIX', ['SAST', 'Dependency', 'IaC']]);
  assert.deepEqual(shop.openFindings, { CRITICAL: 2, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 1, total: 3 });
  assert.deepEqual([shop.deployment.status, shop.deployment.liveUrl, shop.deployment.liveUrlStatus, shop.deployment.health.status, shop.deployment.expiresAt], ['ACTIVE', null, 'pending', 'pending', '2026-11-29T18:00:00.000Z']);
  assert.deepEqual([blog.latestRun, blog.openFindings.total, blog.deployment.liveUrl, blog.deployment.open], [null, 0, null, false]);
  assert.deepEqual(s.latestRuns.map(r => [r.id, r.projectName]), [[40, 'shop'], [39, 'blog']]);
  const empty = await summary(db(), 6);
  assert.deepEqual([empty.projects, empty.latestRuns], [[], []]);
  const old = await summary(db({ missing: ['governance_findings', 'auto_deployments'] }), 5);
  assert.deepEqual([old.findingsAvailable, old.projects[0].openFindings, old.projects[0].deployment], [false, null, null], 'missing tables say "not available", not zero');
});

test('route: 401 without a session; only the caller\'s own projects (user id from the token)', async t => {
  const SECRET = 'summary-route-secret-0123456789';
  const pool = db();
  const dbPath = path.join(__dirname, '../db.js'), saved = require.cache[dbPath];
  require.cache[dbPath] = { id: dbPath, filename: dbPath, loaded: true, exports: pool };
  const routerPath = require.resolve('../routes/projects'); delete require.cache[routerPath];
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const app = express().use('/api/projects', require('../routes/projects'));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (saved) require.cache[dbPath] = saved; else delete require.cache[dbPath]; delete require.cache[routerPath]; if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  const url = `http://127.0.0.1:${s.address().port}/api/projects/summary`;
  assert.equal((await fetch(url)).status, 401);
  const other = await (await fetch(url, { headers: { authorization: `Bearer ${jwt.sign({ id: 6 }, SECRET)}` } })).json();
  assert.deepEqual(other.projects, [], 'another user sees none of these projects');
  const mine = await fetch(url, { headers: { authorization: `Bearer ${jwt.sign({ id: 5 }, SECRET)}` } });
  assert.equal(mine.headers.get('cache-control'), 'no-store');
  assert.equal((await mine.json()).projects.length, 2);
  assert.ok(pool.queries.filter(q => q.sql.startsWith('SELECT id, name, created_at FROM projects')).every(q => [5, 6].includes(q.p[0])));
});

test('execution report: Promote row with its own duration (finishedAt - startedAt), none when not configured', () => {
  const exec = { id: 1, status: 'COMPLETED', stages_completed: 'SAST,Dependency,IaC,Deploy,DAST',
    promote_result: { status: 'PROMOTED', startedAt: '2026-11-29T10:00:00.000Z', finishedAt: '2026-11-29T10:02:30.000Z' } };
  const promote = R.stages(exec, {}, null).find(s => s.stage === 'Promote');
  assert.deepEqual([promote.result, promote.durationMs], ['PASSED', 150000]);
  assert.equal(R.stages({ ...exec, promote_result: JSON.stringify({ status: 'FAILED', startedAt: '2026-11-29T10:00:00Z', finishedAt: '2026-11-29T10:00:05Z', durationMs: 5000 }) }, {}, null).at(-1).durationMs, 5000);
  assert.equal(R.stages({ ...exec, promote_result: { stage: 'Promote', status: 'NOT_CONFIGURED' } }, {}, null).some(s => s.stage === 'Promote'), false);
  assert.equal(R.stages({ ...exec, promote_result: null }, {}, null).some(s => s.stage === 'Promote'), false);
});
