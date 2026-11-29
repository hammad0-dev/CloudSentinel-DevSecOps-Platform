'use strict';
// FR-19.5 alert acknowledgement (who / when, returned and audit-logged) and FR-19.3 live log streaming over SSE
// (routes/monitoring.js). Mock database and mock Loki; no network beyond localhost.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const alerts = require('../services/alertStore');

const SECRET = 'monitoring-ack-test-secret-0123456789';
function alertDb({ missingColumns = false } = {}) {
  const row = { id: 7, rule: 'k8s_pod_restart_loop', severity: 'CRITICAL', source: 'k8s', project_id: 4, status: 'OPEN', details: { key: 'k' }, created_at: new Date('2026-11-29T10:00:00Z'), note: null, resolved_at: null };
  const calls = [];
  return { row, calls, query: async (sql, params) => {
    calls.push({ sql, params });
    if (sql.startsWith('SELECT id FROM projects')) return { rows: params[0] === 1 ? [{ id: 4 }] : [{ id: 9 }] };
    if (sql.startsWith('SELECT * FROM security_alerts WHERE id')) return { rows: params[0] === 7 ? [{ ...row }] : [] };
    if (sql.includes('UPDATE security_alerts')) {
      if (sql.includes('acknowledged_by') && missingColumns) throw Object.assign(new Error('column "acknowledged_by" does not exist'), { code: '42703' });
      Object.assign(row, { status: params[1] }, sql.includes('acknowledged_by') && params[1] === 'ACKNOWLEDGED' ? { acknowledged_by: params[4], acknowledged_at: new Date('2026-11-29T10:05:00Z') } : {});
      return { rows: [{ ...row }] };
    }
    if (sql.startsWith('SELECT * FROM security_alerts')) return { rows: [{ ...row }] };
    throw new Error(sql);
  } };
}
async function serve(t, opts) {
  const old = process.env.JWT_SECRET; process.env.JWT_SECRET = SECRET;
  const app = express().use(express.json()).use('/m', require('../routes/monitoring').create(opts));
  const s = app.listen(0); await new Promise(r => s.once('listening', r));
  t.after(() => { s.closeAllConnections?.(); s.close(); if (old === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = old; });
  return { base: `http://127.0.0.1:${s.address().port}/m`, headers: uid => (uid ? { authorization: `Bearer ${jwt.sign({ id: uid, email: `u${uid}@example.test` }, SECRET)}`, 'content-type': 'application/json' } : { 'content-type': 'application/json' }) };
}

test('acknowledge stores who and when, returns acknowledgedBy / acknowledgedAt, and is audit-logged; 401 / 404 / 409', async t => {
  const db = alertDb(), audit = [];
  const { base, headers } = await serve(t, { db, logs: async () => ({ lines: [] }), audit: e => audit.push(e) });
  const patch = (uid, body) => fetch(`${base}/alerts/7`, { method: 'PATCH', headers: headers(uid), body: JSON.stringify(body) });
  assert.equal((await patch(null, { status: 'ACKNOWLEDGED' })).status, 401);
  assert.equal((await patch(2, { status: 'ACKNOWLEDGED' })).status, 404, 'another user\'s alert');
  const r = await patch(1, { status: 'ACKNOWLEDGED', note: 'looking' });
  assert.equal(r.status, 200);
  const { alert } = await r.json();
  assert.deepEqual([alert.status, alert.acknowledgedBy, alert.acknowledgedAt], ['ACKNOWLEDGED', 'u1@example.test', '2026-11-29T10:05:00.000Z']);
  assert.deepEqual(audit.map(e => [e.event, e.projectId, e.userId, e.detail.alertId, e.detail.by]), [['alert_acknowledged', 4, 1, 7, 'u1@example.test']]);
  assert.doesNotMatch(JSON.stringify(audit), /looking/, 'the note text is not audit-logged');
  assert.equal((await patch(1, { status: 'ACKNOWLEDGED' })).status, 409, 'already acknowledged');
  const listed = await (await fetch(`${base}/alerts`, { headers: headers(1) })).json();
  assert.equal(listed.alerts[0].acknowledgedBy, 'u1@example.test');
});

test('acknowledge still works before migration 031 (no acknowledged_* columns): acknowledgedBy is null', async () => {
  const db = alertDb({ missingColumns: true });
  const a = await alerts.transitionAlert(db, 7, { status: 'ACKNOWLEDGED', actor: 'x@example.test' }, { projectScope: [4] });
  assert.deepEqual([a.status, a.acknowledgedBy, a.acknowledgedAt], ['ACKNOWLEDGED', null, null]);
});

test('log stream: SSE frames with only new lines, project-scoped, 401 / 404 / 400, status frame when Loki fails', async t => {
  let n = 0, fail = false;
  const calls = [];
  const logs = async p => { calls.push(p); if (p.source === 'nope') throw Object.assign(new Error('Invalid source'), { status: 400 }); if (fail) throw Object.assign(new Error('Loki down'), { status: 503 }); if (p.limit === 300) n++; return { lines: Array.from({ length: Math.min(n, 3) }, (_, i) => ({ ts: `2026-11-29T10:00:0${i}Z`, line: `line ${i + 1}`, labels: { source: 'k8s' } })) }; };
  const { base, headers } = await serve(t, { db: alertDb(), logs, logPollMs: 40 });
  assert.equal((await fetch(`${base}/logs/stream?projectId=4`)).status, 401);
  assert.equal((await fetch(`${base}/logs/stream?projectId=9`, { headers: headers(1) })).status, 404, 'another user\'s project');
  assert.equal((await fetch(`${base}/logs/stream?projectId=abc`, { headers: headers(1) })).status, 400);
  assert.equal((await fetch(`${base}/logs/stream?source=nope`, { headers: headers(1) })).status, 400);
  const ctl = new AbortController();
  const res = await fetch(`${base}/logs/stream?projectId=4&source=k8s`, { headers: headers(1), signal: ctl.signal });
  assert.equal(res.status, 200); assert.match(res.headers.get('content-type'), /text\/event-stream/);
  const reader = res.body.getReader(), dec = new TextDecoder();
  let buf = '';
  const until = async pred => { const end = Date.now() + 3000; while (!pred(buf) && Date.now() < end) { const { value, done } = await reader.read(); if (done) break; buf += dec.decode(value, { stream: true }); } };
  await until(b => (b.match(/event: logs/g) || []).length >= 3);
  const frames = [...buf.matchAll(/event: logs\ndata: (.*)\n\n/g)].map(m => JSON.parse(m[1]).lines.map(l => l.line));
  assert.deepEqual(frames.slice(0, 3), [['line 1'], ['line 2'], ['line 3']], 'every frame carries only lines not sent before');
  assert.ok(calls.filter(c => c.limit === 300).every(c => c.source === 'k8s' && c.projectIds.length === 1 && c.projectIds[0] === 4));
  fail = true;
  await until(b => /event: status\ndata: \{"ok":false/.test(b));
  assert.match(buf, /event: status\ndata: \{"ok":false,"error":"Loki down"\}/);
  ctl.abort();
});
