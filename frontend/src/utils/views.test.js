import test from 'node:test';
import assert from 'node:assert/strict';
import { affectedComponent, categoryShares, deploymentView, hardcodedSecretFindings, latestRuns, mergeLogLines, runStatus, scoreTone, secretWarnings, severityCounts, stageRows } from './views.js';

test('severity counts come from the summary only (unknown/informational fold into Info, nothing invented)', () => {
  assert.deepEqual(severityCounts([{ name: 'CRITICAL', value: 2 }, { name: 'HIGH', value: 5 }, { name: 'UNKNOWN', value: 1 }, { name: 'INFORMATIONAL', value: 2 }]), { CRITICAL: 2, HIGH: 5, MEDIUM: 0, LOW: 0, INFO: 3 });
  assert.deepEqual(severityCounts(undefined), { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 });
  assert.equal(scoreTone(null), 'muted'); assert.equal(scoreTone(85), 'ok'); assert.equal(scoreTone(61), 'warn'); assert.equal(scoreTone(12), 'bad');
});

test('run status labels are plain language', () => {
  assert.deepEqual(runStatus('NEEDS_FIX'), { label: 'Needs fix', tone: 'warn' });
  assert.deepEqual(runStatus('STAGE_FAILED'), { label: 'Failed', tone: 'bad' });
  assert.deepEqual(runStatus(undefined), { label: 'No runs yet', tone: 'muted' });
});

test('deployment view: live URL only when safe, "pending" when the load balancer has no address, never empty', () => {
  assert.equal(deploymentView(null).label, 'Status unavailable');
  assert.equal(deploymentView({ hidden: true }).label, 'Auto deploy off');
  assert.equal(deploymentView({ deployment: null }).label, 'Not deployed');
  const pending = deploymentView({ deployment: { status: 'ACTIVE', liveUrl: null, liveUrlStatus: 'pending', health: { status: 'pending' } } });
  assert.equal(pending.label, 'Running on EKS'); assert.equal(pending.liveUrl, null); assert.match(pending.liveText, /pending/);
  const ready = deploymentView({ deployment: { status: 'ACTIVE', liveUrl: 'http://abc.elb.example.com', liveUrlStatus: 'ready', expiresAt: '2026-12-01T00:00:00Z' }, sharedEnvironment: { status: 'running' } });
  assert.equal(ready.liveUrl, 'http://abc.elb.example.com'); assert.equal(ready.liveText, null); assert.equal(ready.sharedEnv, 'running');
  assert.equal(deploymentView({ deployment: { status: 'ACTIVE', liveUrl: 'javascript:alert(1)' } }).liveUrl, null, 'unsafe scheme never becomes a link');
  assert.equal(deploymentView({ deployment: { status: 'DESTROY_FAILED' } }).tone, 'bad');
});

test('latest runs merge projects newest first', () => {
  const out = latestRuns({ 1: { project: { id: 1 }, pipelines: [{ id: 10, started_at: '2026-11-01T00:00:00Z' }] }, 2: { project: { id: 2 }, pipelines: [{ id: 11, started_at: '2026-11-02T00:00:00Z' }, { id: 9 }] } });
  assert.deepEqual(out.map((r) => r.run.id), [11, 10]);
});

test('stage rows: SAST -> Dependency -> IaC -> DAST -> Promote with report durations and counts; not run stays "Not run"', () => {
  const report = { stages: [{ stage: 'SAST', result: 'PASSED', durationMs: 42000 }, { stage: 'Dependency', result: 'BLOCKED', durationMs: 1000 }, { stage: 'IaC', result: 'NOT_RUN' }, { stage: 'Container image', result: 'PASSED' }, { stage: 'DAST', result: 'NOT_RUN', testEnvironment: { status: 'not run' } }],
    scans: { sast: { total_issues: 3, critical: 0 }, dependency: { critical: 2, high: 1, medium: 0, low: 0, unknown: 0 } } };
  const rows = stageRows(report, { promote: { status: 'Passed', raw: 'PROMOTED', detail: 'rolled out' } });
  assert.deepEqual(rows.map((r) => r.name), ['SAST', 'Dependency', 'IaC', 'DAST', 'Promote']);
  assert.deepEqual(rows.map((r) => r.status), ['Passed', 'Blocked', 'Not run', 'Not run', 'Passed']);
  assert.equal(rows[0].durationMs, 42000); assert.equal(rows[0].findings, 3);
  assert.equal(rows[1].findings, 3); assert.equal(rows[1].critical, 2);
  assert.equal(rows[2].findings, null, 'no scan -> no count (not zero)');
  assert.equal(stageRows(null).length, 4, 'no Promote without a promote result');
});


test('hardcoded secrets: SAST/IaC findings about credentials only, deduplicated', () => {
  const lists = [[{ id: 1, source: 'SAST', title: 'Hardcoded password', references_json: ['CWE-798'] }, { id: 2, source: 'DEPENDENCY', title: 'secret-lib CVE' }],
    [{ id: 1, source: 'SAST', title: 'Hardcoded password' }, { id: 3, source: 'IAC', title: 'AWS access key in Terraform variable' }, { id: 4, source: 'SAST', title: 'SQL injection', references_json: ['CWE-89'] }]];
  assert.deepEqual(hardcodedSecretFindings(lists).map((f) => f.id), [1, 3]);
});

test('secret warnings: expired first, then expiring soon, then rotation overdue', () => {
  const w = secretWarnings([
    { namespace: 'n', name: 'ok', expiry: { status: 'OK' }, rotation: { status: 'WITHIN_POLICY' } },
    { namespace: 'n', name: 'late', expiry: { status: 'NOT_SET' }, rotation: { status: 'OVERDUE', text: 'Rotation overdue by 3 days' } },
    { namespace: 'n', name: 'soon', expiry: { status: 'EXPIRING_SOON', text: 'Expires in 5 days' }, rotation: { status: 'NO_POLICY' } },
    { namespace: 'n', name: 'gone', expiry: { status: 'EXPIRED', text: 'Expired 2 days ago' }, rotation: {} },
  ]);
  assert.deepEqual(w.map((x) => [x.name, x.tone]), [['gone', 'bad'], ['soon', 'warn'], ['late', 'warn']]);
});

test('compliance category shares: share of mapped findings, categories without findings left out', () => {
  const s = categoryShares([{ id: 'A01', findings: 3 }, { id: 'A03', findings: 1 }, { id: 'A05', findings: 0 }]);
  assert.deepEqual(s.map((r) => [r.id, r.percent]), [['A01', 75], ['A03', 25]]);
  assert.deepEqual(categoryShares([]), []);
});

test('log tail merge: newest first, duplicates dropped, capped', () => {
  const a = [{ ts: '2026-11-29T10:00:01Z', line: 'b' }, { ts: '2026-11-29T10:00:00Z', line: 'a' }];
  const merged = mergeLogLines(a, [{ ts: '2026-11-29T10:00:01Z', line: 'b' }, { ts: '2026-11-29T10:00:02Z', line: 'c' }], 2);
  assert.deepEqual(merged.map((l) => l.line), ['c', 'b']);
});

test('affected component of an alert comes from its stored details', () => {
  assert.equal(affectedComponent({ details: { namespace: 'cs-p-1', pod: 'app-1', container: 'web' } }), 'Pod cs-p-1/app-1 (container web)');
  assert.equal(affectedComponent({ details: { account: 'a@b' } }), 'Sign-in (account a@b)');
  assert.equal(affectedComponent({ details: {}, source: 'kyverno' }), 'kyverno');
  assert.equal(affectedComponent(null), 'Not reported');
});

test('board rows from GET /projects/summary: deployment views, open findings, latest runs; a missing deployments table is "unavailable", not "not deployed"', async () => {
  const { boardRows } = await import('./views.js');
  const board = { projects: [
    { id: 1, name: 'shop', latestRun: { id: 40, status: 'NEEDS_FIX', startedAt: '2026-11-29T10:00:00Z' }, openFindings: { CRITICAL: 2, total: 2 }, deployment: { status: 'ACTIVE', liveUrl: null, liveUrlStatus: 'pending' } },
    { id: 2, name: 'blog', latestRun: null, openFindings: null, deployment: { status: 'NONE' } },
    { id: 3, name: 'old', latestRun: null, openFindings: null, deployment: null },
  ], latestRuns: [{ projectId: 1, projectName: 'shop', id: 40, status: 'NEEDS_FIX', startedAt: '2026-11-29T10:00:00Z' }] };
  const { rows, runs } = boardRows(board);
  assert.deepEqual(rows.map((r) => r.deploy.label), ['Running on EKS', 'Not deployed', 'Status unavailable']);
  assert.match(rows[0].deploy.liveText, /pending/);
  assert.deepEqual(rows[0].pipelines.map((p) => p.id), [40]); assert.deepEqual(rows[1].pipelines, []);
  assert.equal(rows[1].openFindings, null);
  assert.deepEqual(runs.map((r) => [r.project.name, r.run.id]), [['shop', 40]]);
  assert.deepEqual(boardRows(board, '2').rows.map((r) => r.project.id), [2], 'scoped to the selected project');
  assert.deepEqual(boardRows(null), { rows: [], runs: [] });
});
