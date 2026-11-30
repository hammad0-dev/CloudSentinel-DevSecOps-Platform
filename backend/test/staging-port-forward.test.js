const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const cp = require('node:child_process');

test('per-project forwards deduplicate, recover after exit, and reject invalid targets', async () => {
  const original = cp.spawn;
  const children = [];
  cp.spawn = (command, args) => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    child.kill = () => child.emit('close', 0);
    children.push({ child, command, args });
    queueMicrotask(() => child.stdout.emit('data', 'Forwarding from 0.0.0.0'));
    return child;
  };
  const modulePath = require.resolve('../services/stagingPortForward');
  delete require.cache[modulePath];
  const forwarding = require(modulePath);
  try {
    assert.deepEqual(await forwarding.browserAccess(20, { status: 'FAILED', app_name: 'beginner' }), {});
    assert.equal(children.length, 0);
    await Promise.all([forwarding.ensure(20, 'beginner'), forwarding.ensure(20, 'beginner')]);
    assert.equal(children.length, 1);
    assert.ok(children[0].args.includes('cloudsentinel-p-20'));
    assert.ok(children[0].args.includes('18020:80'));
    assert.equal(await forwarding.ensure(14, 'styled'), 18014);
    children[0].child.emit('close', 1);
    assert.deepEqual(await forwarding.browserAccess(20, { status: 'SUCCESS', app_name: 'beginner' }), { browser_port: 18020 });
    assert.equal(children.length, 3);
    assert.throws(() => forwarding.ensure(20, '--invalid'), /Invalid/);
    assert.throws(() => forwarding.portForProject(60000), /range/);
  } finally { cp.spawn = original; children.forEach(({child}) => child.kill()); }
});
