'use strict';
// Signed single-use links (item 5).
const test = require('node:test');
const assert = require('node:assert/strict');
const { Links, linkKey } = require('../services/autoDeploy/links');
const { MemoryStore } = require('../services/autoDeploy/store');

const KEY = linkKey({ JWT_SECRET: 'unit-test-secret-0123456789abcdef' });
function setup() {
  let t = Date.parse('2026-11-29T00:00:00Z');
  const clock = { now: () => t, advance: ms => { t += ms; } };
  const store = new MemoryStore({ now: clock.now });
  return { clock, store, links: new Links({ store, key: KEY, now: clock.now }) };
}
const status = s => e => e.safe && e.status === s;

test('no key (placeholder JWT secret) means no links', () => {
  assert.equal(linkKey({ JWT_SECRET: 'your_jwt_secret' }), null);
  assert.equal(linkKey({}), null);
});

test('a link is described by GET-equivalent check without being consumed, then works exactly once', async () => {
  const { links, store } = setup();
  const { token, expiresAt } = await links.issue({ userId: 3, projectId: 29, action: 'destroy', binding: 'plan:abc' });
  assert.match(token, /^ad1\.1\.[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{43}$/);
  assert.equal(expiresAt, '2026-11-30T00:00:00.000Z', '24 hours');
  assert.deepEqual(await links.describe(token, 3), { projectId: 29, action: 'destroy', expiresAt });
  assert.deepEqual(await links.describe(token, 3), { projectId: 29, action: 'destroy', expiresAt }, 'describing twice is fine');
  assert.equal(store.links[0].usedAt, null);
  assert.equal(store.links[0].tokenHash.length, 64);
  assert.ok(!JSON.stringify(store.links).includes(token), 'only the hash is stored');
  assert.deepEqual(await links.consume(token, 3, { action: 'destroy', projectId: 29, currentBinding: 'plan:abc' }), { projectId: 29, action: 'destroy' });
  await assert.rejects(links.consume(token, 3, { action: 'destroy', projectId: 29, currentBinding: 'plan:abc' }), status(410), 'reuse refused');
  await assert.rejects(links.describe(token, 3), status(410));
});

test('expired links are refused', async () => {
  const { links, clock } = setup();
  const { token } = await links.issue({ userId: 3, projectId: 29, action: 'confirm', binding: 'b' });
  clock.advance(24 * 3600 * 1000 + 1);
  await assert.rejects(links.describe(token, 3), status(410));
  await assert.rejects(links.consume(token, 3, { action: 'confirm', projectId: 29, currentBinding: 'b' }), status(410));
});

test('another user cannot use or even inspect the link; it stays usable for its owner', async () => {
  const { links } = setup();
  const { token } = await links.issue({ userId: 3, projectId: 29, action: 'destroy', binding: 'b' });
  await assert.rejects(links.describe(token, 4), status(403));
  await assert.rejects(links.consume(token, 4, { action: 'destroy', projectId: 29, currentBinding: 'b' }), status(403));
  assert.equal((await links.consume(token, 3, { action: 'destroy', projectId: 29, currentBinding: 'b' })).projectId, 29);
});

test('tampered, malformed or forged tokens are invalid', async () => {
  const { links } = setup();
  const { token } = await links.issue({ userId: 3, projectId: 29, action: 'destroy', binding: 'b' });
  const parts = token.split('.');
  const flip = s => s.slice(0, -1) + (s.endsWith('A') ? 'B' : 'A');
  for (const bad of ['', 'x', token + 'x', [parts[0], parts[1], flip(parts[2]), parts[3]].join('.'), [parts[0], parts[1], parts[2], flip(parts[3])].join('.'), [parts[0], '2', parts[2], parts[3]].join('.')]) {
    await assert.rejects(links.describe(bad, 3), status(400), `rejects ${bad.slice(0, 12)}`);
  }
  const other = new Links({ store: new MemoryStore(), key: linkKey({ JWT_SECRET: 'a-different-secret-0123456789' }) });
  await assert.rejects(other.describe(token, 3), status(400), 'a token signed with another key is invalid');
});

test('wrong action/project or a changed binding refuses without consuming', async () => {
  const { links } = setup();
  const { token } = await links.issue({ userId: 3, projectId: 29, action: 'confirm', binding: 'commit-1:one-tier' });
  await assert.rejects(links.consume(token, 3, { action: 'destroy', projectId: 29, currentBinding: 'commit-1:one-tier' }), status(400));
  await assert.rejects(links.consume(token, 3, { action: 'confirm', projectId: 30, currentBinding: 'commit-1:one-tier' }), status(400));
  await assert.rejects(links.consume(token, 3, { action: 'confirm', projectId: 29, currentBinding: 'commit-2:one-tier' }), status(409));
  assert.equal((await links.consume(token, 3, { action: 'confirm', projectId: 29, currentBinding: 'commit-1:one-tier' })).action, 'confirm', 'still usable after refusals');
});

test('invalid issue requests are refused', async () => {
  const { links } = setup();
  await assert.rejects(links.issue({ userId: 3, projectId: 29, action: 'apply', binding: 'b' }), status(400));
  await assert.rejects(links.issue({ userId: '3', projectId: 29, action: 'confirm', binding: 'b' }), status(400));
  await assert.rejects(new Links({ store: new MemoryStore(), key: null }).issue({ userId: 3, projectId: 29, action: 'confirm', binding: 'b' }), status(503));
});
