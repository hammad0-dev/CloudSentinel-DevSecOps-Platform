'use strict';
// Notification mailer for auto-deploy. Reuses nodemailer and the SMTP_* settings of routes/auth.js; without working
// SMTP settings every message is written as an .eml file to EMAIL_OUTBOX_DIR (file transport) instead of being sent.
// Every message passes redact() first, is sent at most once per dedupe key and at most EMAIL_RATE_PER_HOUR times per
// recipient per hour. Recipients are stored only as a SHA-256 of the lower-cased address.
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const nodemailer = require('nodemailer');

// Anything that must never reach an inbox: AWS account IDs, ARNs, AWS hostnames (load balancers, EKS endpoints, ECR
// registries), access keys, JWTs and key=value secrets. Links use the parameter name "link", never "token".
const PATTERNS = [
  [/arn:aws[a-z-]*:[^\s"'<>]*/gi, '<arn>'],
  [/\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.amazonaws\.com\b/gi, '<aws-host>'],
  [/(?<![0-9])[0-9]{12}(?![0-9])/g, '<account-id>'],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, '<redacted>'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g, '<redacted>'],
  [/\b(password|passwd|secret|api[_-]?key|access[_-]?key|session[_-]?token)(\s*[:=]\s*)[^\s&<>"']+/gi, '$1$2<redacted>'],
];
// keep: exact strings that survive redaction. Used only for the project's live load-balancer URL in the
// "deployment ready" email, which service.js validates first (http(s)://host[:port], no account ID in it).
function redact(value, keep = []) {
  let s = String(value ?? '');
  const kept = keep.filter(k => typeof k === 'string' && k.length >= 8);
  kept.forEach((k, i) => { s = s.split(k).join(`\u0000KEEP${i}\u0000`); });
  for (const [re, to] of PATTERNS) s = s.replace(re, to);
  kept.forEach((k, i) => { s = s.split(`\u0000KEEP${i}\u0000`).join(k); });
  return s.replace(/\u0000/g, '');
}
const recipientKey = email => crypto.createHash('sha256').update(String(email).trim().toLowerCase()).digest('hex');

function fileTransport(dir) {
  const stream = nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'unix' });
  return {
    kind: 'file',
    async sendMail(message) {
      const info = await stream.sendMail(message);
      await fs.mkdir(dir, { recursive: true, mode: 0o700 });
      const file = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(4).toString('hex')}.eml`);
      await fs.writeFile(file, info.message, { mode: 0o600 });
      return { file };
    },
  };
}
function smtpTransport(smtp) {
  const t = nodemailer.createTransport({ host: smtp.host, port: smtp.port, secure: smtp.secure, auth: { user: smtp.user, pass: smtp.pass } });
  return { kind: 'smtp', sendMail: message => t.sendMail(message) };
}
const defaultTransport = mail => (mail.smtpReady ? smtpTransport(mail.smtp) : fileTransport(mail.outboxDir));

class Mailer {
  // store: { notificationCount(recipientKey, sinceDate), reserveNotification({dedupeKey, recipientKey, kind}) -> bool,
  //          finishNotification(dedupeKey, status) }
  constructor({ config, store, transport = null, now = () => Date.now(), log = console }) {
    Object.assign(this, { cfg: config, store, now, log });
    this.transport = transport || defaultTransport(config.mail);
  }

  async send({ to, kind, dedupeKey, subject, text, html, keep = [] }) {
    if (!to) return { status: 'NO_RECIPIENT' };
    if (!/^[a-z0-9_:.-]{1,200}$/i.test(String(dedupeKey || ''))) throw new Error('A dedupe key is required');
    const rk = recipientKey(to), key = `${dedupeKey}:${rk.slice(0, 16)}`;
    const since = new Date(this.now() - 3600 * 1000);
    if ((await this.store.notificationCount(rk, since)) >= this.cfg.mail.perRecipientPerHour) return { status: 'RATE_LIMITED' };
    if (!(await this.store.reserveNotification({ dedupeKey: key, recipientKey: rk, kind }))) return { status: 'DUPLICATE' };
    const message = { from: this.cfg.mail.from, to, subject: redact(subject).replace(/[\r\n]+/g, ' ').slice(0, 200), text: redact(text, keep), html: redact(html, keep) };
    try {
      await this.transport.sendMail(message);
      await this.store.finishNotification(key, 'SENT');
      return { status: 'SENT', transport: this.transport.kind };
    } catch (e) {
      await this.store.finishNotification(key, 'FAILED').catch(() => {});
      this.log.error?.(`[auto-deploy] email ${kind} not sent (${e.code || 'error'})`); // never log the address or body
      return { status: 'FAILED' };
    }
  }
}

module.exports = { Mailer, redact, recipientKey, fileTransport, smtpTransport };
