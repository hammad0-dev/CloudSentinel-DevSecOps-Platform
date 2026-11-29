'use strict';
// NEEDS FIX email to the project owner and the visible stage list (SAST -> Dependency -> IaC -> DAST -> Promote; the
// Minikube test deploy is shown inside DAST). Mocked transport and in-memory store; no SMTP.
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup, sentTo, PASSED_STAGES, COMMIT } = require('./auto-deploy-fixture');
const { gateResult, testEnvironment } = require('../services/autoDeploy/service');
const { outcomeOf } = require('../services/autoDeploy/emails');

const OWNER = 'owner@example.org';
const PROBLEMS = [
  { kind: 'dockerfile', file: 'Dockerfile', line: 1, error: 'dockerfile parse error on line 1: unknown instruction: FORM (did you mean FROM?)', hint: '"FORM" is not a Dockerfile instruction. Check its spelling.' },
  { kind: 'terraform', file: 'infra/main.tf', line: 6, error: 'Unsupported argument: An argument named "valeu" is not expected here.', hint: 'This argument does not exist for the resource or block.' },
];
const needsFixRun = { id: 140, project_id: 29, status: 'NEEDS_FIX', stages_completed: 'SAST, Dependency, IaC', failure_reason: 'Needs fix: 2 problems in your files (Dockerfile line 1, infra/main.tf line 6). Fix the file and push again.', source_commit: COMMIT, image_tag: null, promote_result: null, needs_fix: { problems: PROBLEMS } };

test('NEEDS FIX email: every problem with file, line, exact error and how to fix it, and "fix the file and push again"', async () => {
  const f = setup({ executions: [needsFixRun] });
  await f.service.onPipelineFinished({ projectId: 29, executionId: 140 });
  const [mail] = sentTo(f.transport, OWNER);
  assert.match(mail.subject, /pipeline run 140 of project "demo" \(#29\): NEEDS FIX$/);
  assert.match(mail.text, /- Dockerfile line 1: dockerfile parse error on line 1: unknown instruction: FORM \(did you mean FROM\?\)\n  How to fix: "FORM" is not a Dockerfile instruction/);
  assert.match(mail.text, /- infra\/main\.tf line 6: Unsupported argument/);
  assert.match(mail.text, /Fix the file and push again\. The next push runs the pipeline again and continues to DAST and Promote/);
  assert.match(mail.text, /- DAST: NOT RUN \(test environment: needs fix\)/);
  assert.doesNotMatch(mail.text, /- Deploy:/);
  assert.match(mail.html, /How to fix/);
  assert.equal(f.engine.calls.filter(c => ['plan', 'apply'].includes(c.name)).length, 0, 'nothing is deployed');
});

test('NEEDS FIX email also goes out with auto deploy off; other runs get nothing from notifyNeedsFix', async () => {
  const f = setup({ env: { AUTO_DEPLOY_ENABLED: 'false' }, executions: [needsFixRun, { ...needsFixRun, id: 141, status: 'COMPLETED', needs_fix: null, stages_completed: PASSED_STAGES }] });
  assert.equal(await f.service.onPipelineFinished({ projectId: 29, executionId: 140 }), null, 'the auto-deploy hook is off');
  await f.service.notifyNeedsFix({ projectId: 29, executionId: 140 });
  await f.service.notifyNeedsFix({ projectId: 29, executionId: 140 });
  assert.equal(sentTo(f.transport, OWNER).length, 1, 'once per run');
  assert.match(sentTo(f.transport, OWNER)[0].text, /Dockerfile line 1/);
  assert.equal(await f.service.notifyNeedsFix({ projectId: 29, executionId: 141 }), null);
  assert.equal(await f.service.notifyNeedsFix({ projectId: 30, executionId: 140 }), null, 'execution of another project');
  assert.equal(sentTo(f.transport, 'other@example.org').length, 0);
});

test('stage rows and reasons: no Deploy stage; the test environment is part of DAST', () => {
  const f = setup();
  const passed = f.service.stageRows({ id: 1, status: 'COMPLETED', stages_completed: PASSED_STAGES });
  assert.deepEqual(passed.map(r => r.stage), ['SAST', 'Dependency', 'IaC', 'DAST']);
  assert.equal(passed[3].result, 'PASSED (test environment: ready)');
  const failed = f.service.stageRows({ id: 2, status: 'ERROR', stages_completed: 'SAST, Dependency, IaC', failure_reason: 'Test environment for DAST failed: rollout' });
  assert.equal(failed[3].result, 'NOT PASSED (test environment: failed)');
  assert.equal(testEnvironment({ status: 'STAGE_FAILED', stages_completed: 'SAST', failure_reason: 'HIGH security vulnerability found in SAST stage.' }), 'not run');
  assert.equal(testEnvironment({ status: 'ERROR', stages_completed: 'SAST, Dependency, IaC', failure_reason: 'Deploy stage failed: old wording' }), 'failed');
  assert.equal(outcomeOf('NEEDS_FIX', 'Needs fix: 1 problem'), 'NEEDS FIX');
  assert.match(gateResult({ id: 3, status: 'COMPLETED', stages_completed: 'SAST, Dependency, IaC, DAST' }).reason, /did not pass DAST \(test environment\)$/);
  assert.match(gateResult(needsFixRun).reason, /ended with NEEDS_FIX: Needs fix/);
});
