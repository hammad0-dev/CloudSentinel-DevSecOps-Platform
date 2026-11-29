'use strict';
// Auto-deploy emails (item 4): mocked transport, no real email is ever sent.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { config } = require('../services/autoDeploy/config');
const { Mailer, redact, fileTransport } = require('../services/autoDeploy/mailer');
const { templates, when } = require('../services/autoDeploy/emails');
const { MemoryStore } = require('../services/autoDeploy/store');

const fakeTransport = () => { const sent = []; return { kind: 'mock', sent, sendMail: async m => { sent.push(m); return {}; } }; };
const SECRET_LIKE = [/[0-9]{12}/, /arn:aws/i, /amazonaws\.com/i, /AKIA[A-Z0-9]{16}/, /eyJ[A-Za-z0-9_-]{8,}\./, /password\s*[:=]\s*(?!<redacted>)/i];

test('config: on by default with cap USD 2.00 and TTL 8 h; invalid numbers fall back; an invalid cap means none', () => {
  const c = config({});
  assert.equal(c.enabled, true, 'auto deploy is on by default');
  assert.equal(c.ttlHours, 8); assert.equal(c.maxPerUser, 1); assert.equal(c.maxActive, 1); assert.equal(c.maxHourlyCost, 2);
  assert.equal(c.mail.smtpReady, false, 'no SMTP settings -> file transport');
  for (const off of ['false', 'FALSE', '0', 'off', 'no']) assert.equal(config({ AUTO_DEPLOY_ENABLED: off }).enabled, false, off);
  assert.equal(config({ INFRA_MAX_HOURLY_COST: '0.75', INFRA_AUTO_DESTROY_HOURS: '2' }).maxHourlyCost, 0.75, 'still configurable');
  assert.equal(config({ INFRA_AUTO_DESTROY_HOURS: '2' }).ttlHours, 2);
  const d = config({ AUTO_DEPLOY_ENABLED: 'true', INFRA_AUTO_DESTROY_HOURS: 'abc', INFRA_MAX_HOURLY_COST: '-1', AUTO_DEPLOY_MAX_PER_USER: '0', ADMIN_EMAIL: 'ops@example.org, not-an-email' });
  assert.equal(d.enabled, true); assert.equal(d.ttlHours, 8); assert.equal(d.maxHourlyCost, null, 'invalid cap -> refuse'); assert.equal(d.maxPerUser, 1);
  assert.deepEqual(d.adminEmails, ['ops@example.org']);
  assert.equal(config({ SMTP_HOST: 'smtp.x', SMTP_USER: 'your_email@gmail.com', SMTP_PASS: 'your_app_password' }).mail.smtpReady, false, 'placeholders are not real SMTP');
});

test('redact removes account IDs, ARNs, AWS hostnames, keys, JWTs and key=value secrets but keeps links', () => {
  const dirty = 'acct 123456789012 arn:aws:iam::123456789012:role/x host a1b2-123.elb.ap-south-1.amazonaws.com and 123456789012.dkr.ecr.ap-south-1.amazonaws.com key AKIAABCDEFGHIJKLMNOP jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig password=hunter2 secret: s3cr3t';
  const clean = redact(dirty);
  for (const re of SECRET_LIKE) assert.doesNotMatch(clean, re);
  assert.doesNotMatch(clean, /hunter2|s3cr3t/);
  const link = 'http://localhost:5173/cloud?project=29&link=ad1.12.abcDEF_-123.xyz_-987';
  assert.equal(redact(link), link);
});

test('mailer: sends once per dedupe key, rate-limits per recipient, and redacts the message', async () => {
  const store = new MemoryStore(), transport = fakeTransport();
  const cfg = config({ EMAIL_RATE_PER_HOUR: '2' });
  const m = new Mailer({ config: cfg, store, transport });
  const msg = { to: 'owner@example.org', kind: 'test', subject: 'x 123456789012', text: 'arn:aws:iam::1:role/x', html: '<p>ok</p>' };
  assert.equal((await m.send({ ...msg, dedupeKey: 'k1' })).status, 'SENT');
  assert.equal((await m.send({ ...msg, dedupeKey: 'k1' })).status, 'DUPLICATE');
  assert.equal((await m.send({ ...msg, dedupeKey: 'k2' })).status, 'SENT');
  assert.equal((await m.send({ ...msg, dedupeKey: 'k3' })).status, 'RATE_LIMITED');
  assert.equal((await m.send({ ...msg, to: 'other@example.org', dedupeKey: 'k3' })).status, 'SENT', 'limit is per recipient');
  assert.equal(transport.sent.length, 3);
  assert.doesNotMatch(transport.sent[0].subject + transport.sent[0].text, /123456789012|arn:aws/);
  assert.ok(store.notifications.every(n => !JSON.stringify(n).includes('@')), 'addresses are not stored');
  assert.equal((await m.send({ ...msg, to: '', dedupeKey: 'k9' })).status, 'NO_RECIPIENT');
});

test('mailer: a failed send is not recorded as sent and can be retried', async () => {
  const store = new MemoryStore();
  let fail = true;
  const m = new Mailer({ config: config({}), store, log: { error() {} }, transport: { kind: 'mock', sendMail: async () => { if (fail) throw Object.assign(new Error('x'), { code: 'ECONNREFUSED' }); } } });
  const msg = { to: 'a@example.org', kind: 't', dedupeKey: 'retry', subject: 's', text: 't', html: 'h' };
  assert.equal((await m.send(msg)).status, 'FAILED');
  fail = false;
  assert.equal((await m.send(msg)).status, 'SENT');
});

test('file transport writes a private .eml with text and HTML parts when SMTP is not configured', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cs-outbox-'));
  const t = fileTransport(dir);
  const { file } = await t.sendMail({ from: 'CloudSentinel <no-reply@localhost>', to: 'a@example.org', subject: 's', text: 'plain body', html: '<p>html body</p>' });
  const body = await fs.readFile(file, 'utf8');
  assert.match(body, /plain body/); assert.match(body, /html body/); assert.match(body, /multipart\/alternative/);
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  await fs.rm(dir, { recursive: true, force: true });
});

test('times are shown in UTC and Asia/Karachi', () => {
  assert.equal(when('2026-11-28T20:00:00Z'), '2026-11-28 20:00 UTC (2026-11-29 01:00 Asia/Karachi)');
  assert.equal(when('2026-11-28T10:30:00Z'), '2026-11-28 10:30 UTC (15:30 Asia/Karachi)');
});

test('every template has text + HTML, escapes HTML and contains no secret-like value', () => {
  const p = { id: 29, name: 'demo <script>' };
  const link = 'http://localhost:5173/cloud?project=29&link=ad1.1.abc.def';
  const all = [
    templates.confirmArchitecture({ project: p, architecture: 'one-tier', components: ['app'], estimate: 0.031, ttlHours: 4, link }),
    templates.deploymentStarted({ project: p, expiresAt: '2026-11-29T00:00:00Z', destroyLink: link, cloudUrl: 'http://localhost:5173/cloud', estimate: 0.03 }),
    templates.pipelineStatus({ project: p, executionId: 126, status: 'COMPLETED', stages: [{ stage: 'SAST', result: 'PASSED' }], blockedReason: null, deployment: 'PROMOTED', reportLink: 'http://localhost:5173/projects/29/executions/126/report' }),
    templates.destroyed({ project: p, reason: 'ttl', at: new Date() }),
    templates.ttlWarning({ project: p, expiresAt: new Date(), destroyLink: link }),
    templates.destroyFailed({ project: p, at: new Date(), reason: 'kill switch engaged' }),
    templates.applyFailed({ project: p, at: new Date(), recovered: true }),
    templates.adminIdle({ idleSince: new Date(), hours: 2 }),
    templates.deploymentReady({ project: p, liveUrl: 'http://203.0.113.7:8080', expiresAt: new Date(), destroyLink: link, cloudUrl: 'http://localhost:5173/cloud' }),
    templates.deploymentRefused({ project: p, reason: 'over the cap', automatic: true }),
    templates.mailTest({ at: new Date(), transport: 'SMTP smtp.example.org' }),
  ];
  for (const m of all) {
    assert.ok(m.subject.startsWith('CloudSentinel: ') && m.text.length > 20 && m.html.startsWith('<div'));
    assert.doesNotMatch(m.html, /<script>/);
    for (const re of SECRET_LIKE) { assert.doesNotMatch(m.text, re); assert.doesNotMatch(m.html, re); }
  }
  assert.match(all[0].text, /USD 0\.031 per hour/); assert.match(all[0].text, /4 hours/);
  assert.match(all[1].text, /Destroy my deployment/); assert.match(all[1].text, /Asia\/Karachi/);
  assert.match(all[0].text, /You confirm once per project/);
  assert.match(all[8].text, /http:\/\/203\.0\.113\.7:8080/); assert.match(all[8].text, /Destroy my deployment/);
});
