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
