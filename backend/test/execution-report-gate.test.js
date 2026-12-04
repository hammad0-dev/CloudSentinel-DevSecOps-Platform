'use strict';
// A static stage is added to stages_completed when its scan finishes, before its gate is evaluated. A run stopped by the
// gate (a HIGH SAST finding) is STAGE_FAILED with that stage last in the list: the report and the CI/CD card must show
// that stage as Blocked, not Passed.
const test = require('node:test');
const assert = require('node:assert/strict');
const R = require('../services/executionReport');

const scan = { status: 'COMPLETED', started_at: '2026-12-05T10:00:00.000Z', completed_at: '2026-12-05T10:00:05.000Z' };
const result = (execution, scans) => Object.fromEntries(R.stages(execution, scans).map(s => [s.stage, s.result]));

test('run stopped by the SAST gate: SAST is Blocked, later stages Not run', () => {
  const r = result({ id: 135, status: 'STAGE_FAILED', stages_completed: 'SAST', failure_reason: 'Blocked: security vulnerability' }, { sast: scan });
  assert.equal(r.SAST, 'BLOCKED'); assert.equal(r.Dependency, 'NOT_RUN'); assert.equal(r.IaC, 'NOT_RUN'); assert.equal(r.DAST, 'NOT_RUN');
});

test('Dependency and IaC gates are reported the same way; the stages before them still passed', () => {
  const dep = result({ id: 1, status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency' }, { sast: scan, dependency: scan });
  assert.deepEqual([dep.SAST, dep.Dependency, dep.IaC], ['PASSED', 'BLOCKED', 'NOT_RUN']);
  const iac = result({ id: 2, status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency, IaC' }, { sast: scan, dependency: scan, iac: scan });
  assert.deepEqual([iac.SAST, iac.Dependency, iac.IaC], ['PASSED', 'PASSED', 'BLOCKED']);
});

test('control: a run that passed or failed later keeps its static stages Passed', () => {
  const ok = result({ id: 3, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST' }, { sast: scan, dependency: scan, iac: scan, dast: scan });
  assert.deepEqual([ok.SAST, ok.Dependency, ok.IaC, ok.DAST], ['PASSED', 'PASSED', 'PASSED', 'PASSED']);
  // STAGE_FAILED after DAST (Promote failed): the last completed stage is Promote, so nothing static is blocked
  const promote = result({ id: 4, status: 'STAGE_FAILED', stages_completed: 'SAST, Dependency, IaC, Deploy, DAST, Promote' }, { sast: scan, dependency: scan, iac: scan, dast: scan });
  assert.deepEqual([promote.SAST, promote.Dependency, promote.IaC], ['PASSED', 'PASSED', 'PASSED']);
  const running = result({ id: 5, status: 'RUNNING', stages_completed: 'SAST' }, { sast: scan });
  assert.equal(running.SAST, 'PASSED');
});
