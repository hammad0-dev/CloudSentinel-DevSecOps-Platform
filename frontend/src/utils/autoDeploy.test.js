import test from 'node:test';
import assert from 'node:assert/strict';
import { countdown, bothZones, linkFromSearch, withoutLink, safeLiveUrl } from './autoDeploy.js';

const TOKEN = `ad1.12.${'a'.repeat(24)}.${'b'.repeat(43)}`;

test('countdown to the auto-destroy time', () => {
  const now = Date.parse('2026-11-29T00:00:00Z');
  assert.equal(countdown('2026-11-29T03:12:00Z', now), '3 h 12 min');
  assert.equal(countdown('2026-11-29T00:00:30Z', now), '1 min');
  assert.equal(countdown('2026-11-28T23:00:00Z', now), 'due now');
  assert.equal(countdown(null, now), null);
});

test('times in UTC and Asia/Karachi', () => {
  assert.equal(bothZones('2026-11-29T04:00:00Z'), '2026-11-29 04:00 UTC (09:00 Asia/Karachi)');
  assert.equal(bothZones('nope'), '');
});

test('emailed link parsing accepts only well-formed tokens and strips them from the URL', () => {
  assert.deepEqual(linkFromSearch(`?project=29&link=${TOKEN}`), { token: TOKEN, projectId: 29 });
  assert.equal(linkFromSearch('?project=29&link=eyJhbGciOi.x.y'), null);
  assert.equal(linkFromSearch('?project=29'), null);
  assert.deepEqual(linkFromSearch(`?link=${TOKEN}&project=abc`), { token: TOKEN, projectId: null });
  assert.equal(withoutLink(`?project=29&link=${TOKEN}`), '?project=29');
  assert.equal(withoutLink(`?link=${TOKEN}`), '');
});

test('safeLiveUrl allows only a plain http(s)://host[:port] link', () => {
  assert.equal(safeLiveUrl('http://lb-1.elb.ap-south-1.amazonaws.com'), 'http://lb-1.elb.ap-south-1.amazonaws.com');
  assert.equal(safeLiveUrl('http://203.0.113.7:8080'), 'http://203.0.113.7:8080');
  for (const bad of ['javascript:alert(1)', 'http://x.example/"><script>', 'data:text/html,x', null, '']) assert.equal(safeLiveUrl(bad), null);
});

test('link refusals map to plain language by code, then by message; unknown refusals show the server message', async () => {
  const { linkRefusal } = await import('./autoDeploy.js');
  assert.match(linkRefusal(409, { error: 'shared EKS environment not running', code: 'SHARED_ENV_DOWN' }), /shared deployment environment is not running.*waits until the environment is up/s);
  assert.match(linkRefusal(409, { error: 'shared EKS environment not running' }), /not running/, 'without a code too');
  assert.match(linkRefusal(409, { error: 'Cannot confirm: the latest pipeline run (#7) ended with FAILED', code: 'RUN_NOT_ELIGIBLE' }), /not eligible/);
  assert.match(linkRefusal(409, { error: 'Cannot confirm: the latest pipeline run (#7) did not pass SAST' }), /not eligible/);
  assert.match(linkRefusal(410, { error: 'This link was already used', code: 'LINK_UNUSABLE' }), /already used or has expired/);
  assert.match(linkRefusal(410, { error: 'This link has expired' }), /already used or has expired/);
  assert.match(linkRefusal(409, { error: 'INFRA_MAX_HOURLY_COST is invalid; automatic deployment is refused', code: 'COST_CAP' }), /cost cap/);
  assert.match(linkRefusal(409, { error: 'estimated cost USD 3.000 per hour is over the cap of USD 2.000' }), /cost cap/);
  assert.match(linkRefusal(403, { error: 'This link belongs to another user', code: 'NOT_OWNER' }), /Only the owner/);
  assert.match(linkRefusal(404, { error: 'Project not found' }), /Only the owner/);
  assert.equal(linkRefusal(409, { error: 'This project already has a deployment (ACTIVE); destroy it first' }), 'This project already has a deployment (ACTIVE); destroy it first');
  assert.match(linkRefusal(500, {}), /HTTP 500/);
  assert.match(linkRefusal(undefined, undefined), /could not be reached/);
});

test('the project of an emailed link is read from ?project=', async () => {
  const { projectFromSearch } = await import('./autoDeploy.js');
  assert.equal(projectFromSearch(`?project=29&link=${TOKEN}`), '29');
  for (const bad of ['', '?project=', '?project=0', '?project=-3', '?project=29abc', '?project=1e400']) assert.equal(projectFromSearch(bad), '', bad);
});

test('Cloud page: "Shared environment: creating", live URL "pending" (never empty) and health text', async () => {
  const { sharedEnvironmentText, liveUrlView, healthText } = await import('./autoDeploy.js');
  assert.equal(sharedEnvironmentText({ sharedEnvironment: { status: 'creating' } }), 'Shared environment: creating (about 20 to 30 minutes), then your project is deployed');
  assert.match(sharedEnvironmentText({ sharedEnvironment: { status: 'not running' }, deployment: { status: 'DEPLOYING', sharedEnv: 'creating' } }), /^Shared environment: creating/);
  assert.equal(sharedEnvironmentText({ sharedEnvironment: { status: 'running' } }), 'Shared environment: running');
  assert.match(sharedEnvironmentText({ sharedEnvironment: { status: 'failed', phase: 'platform' } }), /failed at platform; the next deployment continues from there/);
  assert.equal(sharedEnvironmentText({}), null);
  assert.deepEqual(liveUrlView({ status: 'ACTIVE', liveUrl: null }), { status: 'pending', url: null, text: 'Live URL: pending (waiting for the load balancer address)' });
  assert.deepEqual(liveUrlView({ status: 'ACTIVE', liveUrl: 'javascript:alert(1)' }).status, 'pending', 'an unsafe value is never shown');
  assert.deepEqual(liveUrlView({ status: 'ACTIVE', liveUrl: 'http://k8s-x.elb.example.com' }), { status: 'ready', url: 'http://k8s-x.elb.example.com', text: null });
  assert.equal(liveUrlView({ status: 'DESTROYED', liveUrl: null }).status, null);
  assert.equal(healthText({ status: 'healthy', detail: 'HTTP 200', checkedAt: '2026-11-29T04:00:00Z' }), 'Health: healthy (HTTP 200, checked 2026-11-29 04:00 UTC (09:00 Asia/Karachi))');
  assert.equal(healthText({ status: 'pending', detail: 'waiting for the load balancer address' }), 'Health: pending (waiting for the load balancer address)');
  assert.equal(healthText({ status: 'unhealthy', detail: 'HTTP 503' }), 'Health: not healthy yet (HTTP 503)');
  assert.equal(healthText(null), null);
});

test('progressView: steps with the current one, fixed labels, failure detail; null when nothing runs', async () => {
  const { progressView } = await import('./autoDeploy.js');
  const steps = (states) => ['plan', 'checks', 'apply', 'platform', 'deploy', 'load_balancer'].map((key, i) => ({ key, state: states[i], label: '<b>ignored</b>' }));
  const v = progressView({ progress: { steps: steps(['done', 'done', 'current', 'pending', 'pending', 'pending']), current: 'apply' } });
  assert.equal(v.title, 'Now: Apply (step 3 of 6)');
  assert.deepEqual(v.steps.map((s) => s.label), ['Plan', 'Checks (Trivy, plan policy, cost cap)', 'Apply', 'Platform install', 'Deploy the app', 'Waiting for load balancer']);
  assert.equal(v.steps[2].text, 'in progress');
  const reused = progressView({ progress: { steps: steps(['skipped', 'skipped', 'skipped', 'skipped', 'done', 'current']) } });
  assert.equal(reused.title, 'Now: Waiting for load balancer (step 2 of 2)');
  assert.match(reused.steps[0].text, /already running/);
  const failed = progressView({ progress: { steps: steps(['failed', 'pending', 'pending', 'pending', 'pending', 'pending']), failed: true, detail: 'AWS sign-in needed: sign in again with aws login --profile cloudsentinel-admin, then retry; nothing was changed' } });
  assert.equal(failed.title, 'Stopped at: Plan'); assert.equal(failed.failed, true); assert.match(failed.detail, /aws login --profile cloudsentinel-admin/);
  assert.equal(progressView({ progress: { steps: steps(['done', 'done', 'done', 'done', 'done', 'done']) } }).title, 'Deployment steps: all done');
  assert.equal(progressView({ progress: null }), null);
  assert.equal(progressView({ progress: { steps: [{ key: 'evil', state: 'current' }] } }), null);
});
