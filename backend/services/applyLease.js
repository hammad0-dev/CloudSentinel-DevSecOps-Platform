'use strict';
// Scoped opening of the apply gate for the automatic flow (docs/auto-deploy.md, "Kill switch").
//
// Resting state: the kill-switch file <root>/KILL_SWITCH exists and applies are refused. The automatic flow opens the
// gate ONLY around one engine apply or destroy:
//
//   1. write the journal <root>/KILL_SWITCH.lease (atomic: temp file + rename). While the journal exists, applyGate()
//      refuses every apply and destroy that does not run inside this lease (so removing the file never opens the gate
//      for a manual request that happens to run at the same time);
//   2. remove KILL_SWITCH;
//   3. run the apply/destroy inside an AsyncLocalStorage scope. Inside the scope INFRA_APPLY_ENABLED counts as true.
//      This is never written to process.env, so nothing outside the scope, and nothing after a crash, is enabled;
//   4. finally (success, error or throw): write KILL_SWITCH again, then delete the journal.
//
// Crash between 1 and 4: the journal is still there, so every apply/destroy is refused. recover() runs at startup
// and restores KILL_SWITCH and removes the journal.
// Never lifted: INFRA_KILL_SWITCH=on (the operator's hard stop) and AUTO_DEPLOY_MANAGE_GATES=false.
// One lease at a time in this process (leases are serialized).
const fs = require('node:fs');
const path = require('node:path');
const { AsyncLocalStorage } = require('node:async_hooks');

const scope = new AsyncLocalStorage();
const RESTING = 'CloudSentinel kill switch (resting state). The automatic flow removes it only during its own apply or destroy.\n';

const killFile = root => path.join(root, 'KILL_SWITCH');
const journalFile = root => path.join(root, 'KILL_SWITCH.lease');
const exists = f => { try { fs.accessSync(f); return true; } catch { return false; } };

// For applyGate(): the lease this async call chain runs in (null outside any lease).
function current() { return scope.getStore() || null; }

function writeAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

class ApplyLease {
  // root: the engine artifact root (where KILL_SWITCH lives). env: settings (INFRA_KILL_SWITCH, ...).
  constructor({ root, env = process.env, log = console, now = () => Date.now() }) {
    Object.assign(this, { root, env, log, now });
    this.queue = Promise.resolve();
  }

  hardStop() {
    if (this.env.INFRA_KILL_SWITCH === 'on') return 'Kill switch INFRA_KILL_SWITCH=on (operator hard stop; never lifted automatically)';
    return null;
  }

  // Restores the resting state after a crash or kill during a lease. Safe to call at any time outside a lease.
  recover() {
    const journal = journalFile(this.root);
    if (!exists(journal)) return { restored: false };
    let label = 'unknown';
    try { label = JSON.parse(fs.readFileSync(journal, 'utf8')).label || label; } catch { /* unreadable journal: still restore */ }
    writeAtomic(killFile(this.root), RESTING);
    fs.rmSync(journal, { force: true });
    this.log.error?.(`[auto-deploy] kill switch restored at startup (an automatic ${label} was interrupted)`);
    return { restored: true, label };
  }

  // Startup with managed gates: the resting state is "kill-switch file present". Creates it when it is missing
  // (outside a lease). Returns true when it was created.
  ensureResting() {
    if (exists(journalFile(this.root)) || exists(killFile(this.root))) return false;
    writeAtomic(killFile(this.root), RESTING);
    return true;
  }

  // Runs fn() with the gate open for this call chain only; always restores the kill switch afterwards.
  with(label, fn) {
    const run = async () => {
      const stop = this.hardStop();
      if (stop) throw Object.assign(new Error(stop), { safe: true, status: 409 });
      if (!/^[a-z0-9:-]{1,60}$/.test(label)) throw new Error('Invalid lease label');
      const journal = journalFile(this.root), kill = killFile(this.root);
      writeAtomic(journal, JSON.stringify({ label, pid: process.pid, at: new Date(this.now()).toISOString() }));
      try {
        fs.rmSync(kill, { force: true });
        return await scope.run({ label, applyEnabled: true }, fn);
      } finally {
        // Restore before anything else; a failure here leaves the journal, which still blocks every apply.
        writeAtomic(kill, RESTING);
        fs.rmSync(journal, { force: true });
      }
    };
    const result = this.queue.then(run, run);
    this.queue = result.catch(() => {});
    return result;
  }
}

module.exports = { ApplyLease, current, killFile, journalFile, RESTING };
