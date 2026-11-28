'use strict';
// Auto-deploy settings (docs/auto-deploy.md). Everything is off unless AUTO_DEPLOY_ENABLED=true; with it off no
// route, timer, email or pipeline hook of this feature does anything. Values are parsed defensively: an invalid
// number falls back to the safe default, and an invalid or unset cost cap disables automatic applies (fail closed).
const os = require('node:os');
const path = require('node:path');

function int(v, def, min, max) {
  const n = Number(v);
  return v !== undefined && v !== '' && Number.isInteger(n) && n >= min && n <= max ? n : def;
}
function positive(v, def, max) {
  const n = Number(v);
  return v !== undefined && v !== '' && Number.isFinite(n) && n > 0 && n <= max ? n : def;
}
const list = v => String(v || '').split(',').map(s => s.trim()).filter(s => /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(s));
const PLACEHOLDER = /your_email|your_app_password|example\.(com|invalid)$/i;

function config(env = process.env) {
  const smtp = { host: env.SMTP_HOST || '', port: int(env.SMTP_PORT, 587, 1, 65535), secure: env.SMTP_SECURE === 'true', user: env.SMTP_USER || '', pass: env.SMTP_PASS || '' };
  // Same rule as routes/auth.js: placeholder or missing SMTP settings mean "do not send", so mail goes to files.
  const smtpReady = Boolean(smtp.host && smtp.user && smtp.pass && !PLACEHOLDER.test(smtp.user) && !PLACEHOLDER.test(smtp.pass));
  return {
    enabled: env.AUTO_DEPLOY_ENABLED === 'true',
    ttlHours: positive(env.INFRA_AUTO_DESTROY_HOURS, 4, 72),
    warnMinutes: 30,
    maxHourlyCost: positive(env.INFRA_MAX_HOURLY_COST, null, 100),
    maxPerUser: int(env.AUTO_DEPLOY_MAX_PER_USER, 1, 1, 10),
    maxActive: int(env.AUTO_DEPLOY_MAX_ACTIVE, 1, 1, 20),
    idleAdminHours: 2,
    linkTtlHours: 24,
    sweepSeconds: int(env.AUTO_DEPLOY_SWEEP_SECONDS, 60, 15, 3600),
    adminEmails: list(env.ADMIN_EMAIL),
    publicAppUrl: String(env.PUBLIC_APP_URL || env.FRONTEND_URL || 'http://localhost:5173').replace(/\/+$/, ''),
    kubeContext: env.PROMOTE_KUBE_CONTEXT || '',
    mail: {
      smtp, smtpReady,
      from: env.EMAIL_FROM || env.SMTP_FROM || smtp.user || 'CloudSentinel <no-reply@localhost>',
      outboxDir: env.EMAIL_OUTBOX_DIR ? env.EMAIL_OUTBOX_DIR.replace(/^~(?=\/|$)/, os.homedir()) : path.join(os.homedir(), '.cloudsentinel', 'mail-outbox'),
      perRecipientPerHour: int(env.EMAIL_RATE_PER_HOUR, 20, 1, 500),
    },
  };
}

module.exports = { config };
