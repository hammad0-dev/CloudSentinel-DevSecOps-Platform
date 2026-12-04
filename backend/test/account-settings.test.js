'use strict';
// Account settings without a database: password rules, email time localisation, and the email preference applied in
// the auto-deploy notifyOwner (mocked transport and in-memory store; no SMTP).
const test = require('node:test');
const assert = require('node:assert/strict');
const { passwordProblems } = require('../services/passwordPolicy');
const { when, localizeTimes } = require('../services/autoDeploy/emails');
const { setup, sentTo, PASSED_STAGES } = require('./auto-deploy-fixture');

test('password rules match the registration form and refuse passwords bcrypt would truncate', () => {
  assert.deepEqual(passwordProblems('Start#Pass1'), []);
  assert.deepEqual(passwordProblems('short1!A'), []);
  assert.deepEqual(passwordProblems('alllowercase'), ['One uppercase letter (A-Z)', 'One number (0-9)', 'One special character']);
  assert.deepEqual(passwordProblems('Ab1!'), ['At least 8 characters']);
  assert.ok(passwordProblems(`Aa1!${'x'.repeat(80)}`).includes('At most 72 bytes'));
  assert.deepEqual(passwordProblems(undefined), ['A password is required']);
});

test('email times: default Asia/Karachi is unchanged; localizeTimes rewrites them for the recipient timezone', () => {
  const d = new Date('2026-11-29T01:00:00Z');
  assert.equal(when(d), '2026-11-29 01:00 UTC (06:00 Asia/Karachi)');
  const text = `Expires at ${when(d)}. Started ${when(new Date('2026-11-28T22:30:00Z'))}.`;
  assert.equal(localizeTimes(text, 'America/New_York'), 'Expires at 2026-11-29 01:00 UTC (2026-11-28 20:00 America/New_York). Started 2026-11-28 22:30 UTC (17:30 America/New_York).');
  assert.equal(localizeTimes(text, 'Asia/Karachi'), text);
  assert.equal(localizeTimes(text, null), text);
  assert.equal(localizeTimes(text, 'Not/AZone'), text, 'an unknown zone leaves the text as it was');
});

const OWNER = 'owner@example.org';
const contact = (over = {}) => async (id) => (id === 3 ? { email: OWNER, timezone: null, notifyPipelineStatus: true, ...over } : { email: 'other@example.org' });

test('pipeline results email is skipped when the owner turned it off; it is sent by default', async () => {
  const run = { id: 150, project_id: 29, status: 'COMPLETED', stages_completed: PASSED_STAGES, failure_reason: null, source_commit: 'c'.repeat(40) };
  const on = setup({ executions: [run] });
  on.store.userContact = contact();
  assert.equal((await on.service.notifyOwner(await on.project(29), 'pipeline-status', 'pipeline:150', { subject: 's', text: 't', html: 'h' })).status, 'SENT');
  assert.equal(sentTo(on.transport, OWNER).length, 1);

  const off = setup({ executions: [run] });
  off.store.userContact = contact({ notifyPipelineStatus: false });
  assert.equal((await off.service.notifyOwner(await off.project(29), 'pipeline-status', 'pipeline:150', { subject: 's', text: 't', html: 'h' })).status, 'OPTED_OUT');
  assert.equal(sentTo(off.transport, OWNER).length, 0);
});

test('confirmation, deployment, destroy and warning emails are always sent, even with pipeline results off', async () => {
  const f = setup();
  f.store.userContact = contact({ notifyPipelineStatus: false });
  const p = await f.project(29);
  for (const kind of ['confirm', 'started', 'ready', 'refused', 'deployment-waiting', 'shared-creating', 'apply-failed', 'destroyed', 'destroy-failed', 'ttl-warning']) {
    assert.equal((await f.service.notifyOwner(p, kind, `${kind}:1`, { subject: kind, text: 't', html: 'h' })).status, 'SENT', kind);
  }
  assert.equal(sentTo(f.transport, OWNER).length, 10);
});

test("owner emails show times in the owner's timezone", async () => {
  const f = setup();
  f.store.userContact = contact({ timezone: 'Europe/London' });
  const at = when(new Date('2026-11-29T01:00:00Z'));
  await f.service.notifyOwner(await f.project(29), 'ttl-warning', 'ttl-warning:9', { subject: `destroyed at ${at}`, text: `Destroyed at ${at}.`, html: `<p>${at}</p>` });
  const [mail] = sentTo(f.transport, OWNER);
  assert.match(mail.text, /2026-11-29 01:00 UTC \(01:00 Europe\/London\)/);
  assert.doesNotMatch(mail.text + mail.subject + mail.html, /Asia\/Karachi/);
});

test('a store without userContact (before migration 032) still emails the owner with the default timezone', async () => {
  const f = setup();
  assert.equal(typeof f.store.userContact, 'undefined');
  assert.equal((await f.service.notifyOwner(await f.project(29), 'pipeline-status', 'pipeline:151', { subject: 's', text: 't', html: 'h' })).status, 'SENT');
});
