'use strict';
// Kill switch (services/applyLease.js + eksWorkloadEngine.applyGate): the automatic flow lifts the kill-switch file and
// enables apply ONLY inside its own apply/destroy, restores both afterwards on success, error and crash, and never
// writes INFRA_APPLY_ENABLED to the environment. Temporary directories only; nothing is applied.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ApplyLease, killFile, journalFile } = require('../services/applyLease');
const { applyGate } = require('../services/eksWorkloadEngine');

const root = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lease-')); fs.writeFileSync(killFile(d), 'operator\n'); return d; };
const exists = f => fs.existsSync(f);
function withEnv(t, vars) {
  const old = {}; for (const k of Object.keys(vars)) { old[k] = process.env[k]; if (vars[k] === undefined) delete process.env[k]; else process.env[k] = vars[k]; }
  t.after(() => { for (const k of Object.keys(old)) { if (old[k] === undefined) delete process.env[k]; else process.env[k] = old[k]; } });
}

test('inside the lease only: kill-switch file removed and apply enabled; restored afterwards; env never written', async t => {
  withEnv(t, { INFRA_APPLY_ENABLED: undefined, INFRA_KILL_SWITCH: undefined });
  const r = root(), lease = new ApplyLease({ root: r, env: process.env, log: {} });
  assert.deepEqual(applyGate(r).reasons, ['INFRA_APPLY_ENABLED is not true', 'Kill switch file present'], 'resting state: refused');
  let inside, outside, release;
  const gateOpen = new Promise(res => { release = res; });
  const job = lease.with('apply', async () => {
    inside = applyGate(r);
    assert.equal(exists(killFile(r)), false, 'file lifted during the apply');
    assert.equal(exists(journalFile(r)), true, 'journal written before the file was removed');
    await gateOpen;
    return 'applied';
  });
  await new Promise(res => setImmediate(res));
  outside = applyGate(r); // a concurrent request outside the lease (for example a manual apply)
  release();
  assert.equal(await job, 'applied');
  assert.deepEqual(inside, { enabled: true, reasons: [] });
  assert.equal(outside.enabled, false);
  assert.ok(outside.reasons.includes('INFRA_APPLY_ENABLED is not true'));
  assert.ok(outside.reasons.includes('Kill switch lifted only for an automatic deployment in progress'), 'removing the file never opens the gate for anyone else');
  assert.equal(exists(killFile(r)), true, 'restored'); assert.equal(exists(journalFile(r)), false);
  assert.equal(process.env.INFRA_APPLY_ENABLED, undefined, 'INFRA_APPLY_ENABLED was never written');
  assert.equal(applyGate(r).enabled, false, 'refused again after the lease');
});

test('an error inside the apply still restores the kill switch', async t => {
  withEnv(t, { INFRA_APPLY_ENABLED: undefined, INFRA_KILL_SWITCH: undefined });
  const r = root(), lease = new ApplyLease({ root: r, env: process.env, log: {} });
  await assert.rejects(lease.with('destroy', async () => { throw new Error('terraform failed'); }), /terraform failed/);
  assert.equal(exists(killFile(r)), true); assert.equal(exists(journalFile(r)), false);
  assert.equal(applyGate(r).enabled, false);
  // a synchronous throw too
  await assert.rejects(lease.with('apply', () => { throw new Error('sync'); }), /sync/);
  assert.equal(exists(killFile(r)), true);
});

test('crash during a lease: everything stays refused until startup restores the kill switch', async t => {
  withEnv(t, { INFRA_APPLY_ENABLED: 'true', INFRA_KILL_SWITCH: undefined });
  const r = root();
  // what a killed process leaves behind: journal written, kill-switch file removed
  fs.writeFileSync(journalFile(r), JSON.stringify({ label: 'shared-apply', pid: 1 }));
  fs.rmSync(killFile(r));
  assert.equal(applyGate(r).enabled, false, 'even with INFRA_APPLY_ENABLED=true and no kill-switch file');
  assert.deepEqual(applyGate(r).reasons, ['Kill switch lifted only for an automatic deployment in progress']);
  const logged = [];
  const out = new ApplyLease({ root: r, env: process.env, log: { error: m => logged.push(m) } }).recover();
  assert.deepEqual(out, { restored: true, label: 'shared-apply' });
  assert.equal(exists(killFile(r)), true); assert.equal(exists(journalFile(r)), false);
  assert.match(logged[0], /kill switch restored at startup \(an automatic shared-apply was interrupted\)/);
  assert.deepEqual(new ApplyLease({ root: r, env: process.env, log: {} }).recover(), { restored: false });
  // an unreadable journal is restored too
  fs.writeFileSync(journalFile(r), 'not json'); fs.rmSync(killFile(r));
  assert.equal(new ApplyLease({ root: r, env: process.env, log: {} }).recover().restored, true);
  assert.equal(exists(killFile(r)), true);
});

test('INFRA_KILL_SWITCH=on (operator hard stop) is never lifted; nothing runs', async t => {
  withEnv(t, { INFRA_KILL_SWITCH: 'on' });
  const r = root(), lease = new ApplyLease({ root: r, env: process.env, log: {} });
  let ran = false;
  await assert.rejects(lease.with('apply', async () => { ran = true; }), /operator hard stop/);
  assert.equal(ran, false); assert.equal(exists(killFile(r)), true); assert.equal(exists(journalFile(r)), false);
  assert.match(lease.hardStop(), /INFRA_KILL_SWITCH=on/);
});

test('leases are serialized; the resting file is created at startup when missing', async t => {
  withEnv(t, { INFRA_KILL_SWITCH: undefined });
  const r = root(), lease = new ApplyLease({ root: r, env: process.env, log: {} });
  const order = [];
  const one = lease.with('apply', async () => { order.push('1 start'); await new Promise(res => setTimeout(res, 20)); order.push('1 end'); });
  const two = lease.with('destroy', async () => { order.push('2 start'); order.push('2 end'); });
  await Promise.all([one, two]);
  assert.deepEqual(order, ['1 start', '1 end', '2 start', '2 end']);
  fs.rmSync(killFile(r));
  assert.equal(lease.ensureResting(), true); assert.equal(exists(killFile(r)), true);
  assert.equal(lease.ensureResting(), false);
  fs.writeFileSync(journalFile(r), '{}'); fs.rmSync(killFile(r));
  assert.equal(lease.ensureResting(), false, 'not while a journal exists (recover() handles that)');
  await assert.rejects(lease.with('../../x', () => {}), /Invalid lease label/);
});
