'use strict';
// Persistence for auto-deploy (migration 027). PgStore is used by the server; MemoryStore implements the same
// interface for tests. No email address, secret or cloud identifier is stored here.

class MemoryStore {
  constructor() { this.notifications = []; }
  // ---- notifications (dedupe + rate limit) ----
  async notificationCount(recipientKey, since) { return this.notifications.filter(n => n.recipientKey === recipientKey && n.status !== 'FAILED' && n.at >= since).length; }
  async reserveNotification({ dedupeKey, recipientKey, kind }) {
    if (this.notifications.some(n => n.dedupeKey === dedupeKey)) return false;
    this.notifications.push({ dedupeKey, recipientKey, kind, status: 'RESERVED', at: new Date() });
    return true;
  }
  async finishNotification(dedupeKey, status) {
    const n = this.notifications.find(x => x.dedupeKey === dedupeKey);
    if (!n) return;
    if (status === 'FAILED') this.notifications.splice(this.notifications.indexOf(n), 1); // a failed send may be retried
    else n.status = status;
  }
}

class PgStore {
  constructor(pool) { this.pool = pool; }
  async notificationCount(recipientKey, since) {
    const r = await this.pool.query("SELECT count(*)::int AS n FROM auto_deploy_notifications WHERE recipient_key=$1 AND created_at>=$2 AND status<>'FAILED'", [recipientKey, since]);
    return r.rows[0].n;
  }
  async reserveNotification({ dedupeKey, recipientKey, kind }) {
    const r = await this.pool.query("INSERT INTO auto_deploy_notifications (dedupe_key,recipient_key,kind,status) VALUES ($1,$2,$3,'RESERVED') ON CONFLICT (dedupe_key) DO NOTHING RETURNING id", [dedupeKey, recipientKey, kind]);
    return r.rows.length === 1;
  }
  async finishNotification(dedupeKey, status) {
    if (status === 'FAILED') await this.pool.query('DELETE FROM auto_deploy_notifications WHERE dedupe_key=$1', [dedupeKey]);
    else await this.pool.query('UPDATE auto_deploy_notifications SET status=$2, sent_at=NOW() WHERE dedupe_key=$1', [dedupeKey, status]);
  }
}

module.exports = { MemoryStore, PgStore };
