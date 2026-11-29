'use strict';
// Signed, single-use action links for auto-deploy emails (confirm architecture / destroy my deployment).
//
// Token: ad1.<row id>.<random nonce>.<HMAC-SHA256>. The HMAC covers the id, nonce, user, project, action, the binding
// hash and the expiry, keyed with a key derived (HKDF) from AUTO_DEPLOY_LINK_SECRET or JWT_SECRET. The database keeps
// only SHA-256(token) and marks it used atomically, so a link works once. A link is bound to one user, one project,
// one action and one binding (the analysed commit + architecture for confirm, the applied plan hash for destroy):
// if the binding changed, the link is refused and nothing is consumed. Opening a link (GET) only describes it; the
// action needs an authenticated POST by the same user.
const crypto = require('node:crypto');

const ACTIONS = ['confirm', 'destroy'];
const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const b64 = buf => buf.toString('base64url');
const fail = (message, status, code = undefined) => Object.assign(new Error(message), { safe: true, status, ...(code ? { code } : {}) });

function linkKey(env = process.env) {
  const secret = env.AUTO_DEPLOY_LINK_SECRET || env.JWT_SECRET;
  if (!secret || secret.length < 16 || /your_jwt_secret/.test(secret)) return null;
  return Buffer.from(crypto.hkdfSync('sha256', secret, 'cloudsentinel', 'auto-deploy-links-v1', 32));
}

class Links {
  constructor({ store, key = linkKey(), now = () => Date.now(), ttlMs = 24 * 3600 * 1000 }) {
    Object.assign(this, { store, key, now, ttlMs });
  }
  sign(f) { return b64(crypto.createHmac('sha256', this.key).update(['ad1', f.id, f.nonce, f.userId, f.projectId, f.action, f.bindingHash, f.expiresAt].join('|')).digest()); }

  async issue({ userId, projectId, action, binding }) {
    if (!this.key) throw fail('Action links are unavailable: set AUTO_DEPLOY_LINK_SECRET or JWT_SECRET', 503);
    if (!ACTIONS.includes(action) || !Number.isSafeInteger(userId) || !Number.isSafeInteger(projectId) || !binding) throw fail('Invalid link request', 400);
    const nonce = b64(crypto.randomBytes(18)), bindingHash = sha256(binding);
    const expiresAt = new Date(this.now() + this.ttlMs).toISOString();
    const id = await this.store.createLinkToken({ userId, projectId, action, bindingHash, expiresAt, tokenHash: null });
    const token = `ad1.${id}.${nonce}.${this.sign({ id, nonce, userId, projectId, action, bindingHash, expiresAt })}`;
    await this.store.setLinkTokenHash(id, sha256(token));
    return { token, expiresAt };
  }

  // Validates signature, owner, expiry and single use. Never consumes.
  async check(token, userId) {
    const m = /^ad1\.([1-9][0-9]{0,15})\.([A-Za-z0-9_-]{24})\.([A-Za-z0-9_-]{43})$/.exec(String(token || ''));
    if (!m || !this.key) throw fail('Invalid link', 400);
    const row = await this.store.getLinkToken(Number(m[1]));
    if (!row || row.tokenHash !== sha256(token)) throw fail('Invalid link', 400);
    const expected = this.sign({ id: row.id, nonce: m[2], userId: row.userId, projectId: row.projectId, action: row.action, bindingHash: row.bindingHash, expiresAt: new Date(row.expiresAt).toISOString() });
    if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(m[3]))) throw fail('Invalid link', 400);
    if (row.userId !== userId) throw fail('This link belongs to another user', 403, 'NOT_OWNER');
    if (row.usedAt) throw fail('This link was already used', 410, 'LINK_UNUSABLE');
    if (Date.parse(row.expiresAt) <= this.now()) throw fail('This link has expired', 410, 'LINK_UNUSABLE');
    return row;
  }

  async describe(token, userId) { const r = await this.check(token, userId); return { projectId: r.projectId, action: r.action, expiresAt: new Date(r.expiresAt).toISOString() }; }

  // currentBinding: what the action is about now; a mismatch refuses without consuming.
  async consume(token, userId, { action, projectId, currentBinding }) {
    const row = await this.check(token, userId);
    if (row.action !== action || row.projectId !== projectId) throw fail('Invalid link for this action', 400);
    if (row.bindingHash !== sha256(currentBinding)) throw fail('This link no longer matches the deployment; use the newest email or the Cloud page', 409, 'LINK_UNUSABLE');
    if (!(await this.store.useLinkToken(row.id))) throw fail('This link was already used', 410, 'LINK_UNUSABLE');
    return { projectId: row.projectId, action: row.action };
  }
}

module.exports = { Links, linkKey, ACTIONS };
