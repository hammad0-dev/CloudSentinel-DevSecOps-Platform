'use strict';
// Persistence for auto-deploy (migration 027). PgStore is used by the server; MemoryStore implements the same
// interface for tests. No email address, secret or cloud identifier is stored here.

class MemoryStore {
  constructor({ now = () => Date.now() } = {}) { this.notifications = []; this.links = []; this.now = now; }
  // ---- single-use links ----
  async createLinkToken(f) { const id = this.links.length + 1; this.links.push({ ...f, id, usedAt: null }); return id; }
  async setLinkTokenHash(id, tokenHash) { this.links[id - 1].tokenHash = tokenHash; }
  async getLinkToken(id) { const r = this.links[id - 1]; return r ? { ...r } : null; }
  async useLinkToken(id) {
    const r = this.links[id - 1];
    if (!r || r.usedAt || Date.parse(r.expiresAt) <= this.now()) return false;
    r.usedAt = new Date(this.now()).toISOString();
    return true;
  }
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

const linkRow = r => r && { id: r.id, userId: r.user_id, projectId: r.project_id, action: r.action, bindingHash: r.binding_hash, tokenHash: r.token_hash, expiresAt: r.expires_at, usedAt: r.used_at };

class PgStore {
  constructor(pool) { this.pool = pool; }
  async createLinkToken({ userId, projectId, action, bindingHash, expiresAt }) {
    const r = await this.pool.query('INSERT INTO auto_deploy_links (user_id,project_id,action,binding_hash,expires_at) VALUES ($1,$2,$3,$4,$5) RETURNING id', [userId, projectId, action, bindingHash, expiresAt]);
    return r.rows[0].id;
  }
  async setLinkTokenHash(id, tokenHash) { await this.pool.query('UPDATE auto_deploy_links SET token_hash=$2 WHERE id=$1 AND token_hash IS NULL', [id, tokenHash]); }
  async getLinkToken(id) { return linkRow((await this.pool.query('SELECT * FROM auto_deploy_links WHERE id=$1', [id])).rows[0]); }
  async useLinkToken(id) {
    const r = await this.pool.query('UPDATE auto_deploy_links SET used_at=NOW() WHERE id=$1 AND used_at IS NULL AND expires_at>NOW() RETURNING id', [id]);
    return r.rows.length === 1;
  }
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
