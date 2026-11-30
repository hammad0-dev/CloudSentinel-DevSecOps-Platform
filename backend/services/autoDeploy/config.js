'use strict';
// Auto-deploy settings (docs/auto-deploy.md). On by default; AUTO_DEPLOY_ENABLED=false turns it off, and then no
// route, timer, email or pipeline hook of this feature does anything. Values are parsed defensively: an invalid
// number falls back to the safe default, and an INVALID cost cap (not a number, <= 0, > 100) disables automatic
// applies (fail closed). An unset cap uses the default of USD 2.00 per hour.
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
const OFF = /^(false|0|no|off)$/i;
const PLACEHOLDER = /your_email|your_app_password|example\.(com|invalid)$/i;

function config(env = process.env) {
  const smtp = { host: env.SMTP_HOST || '', port: int(env.SMTP_PORT, 587, 1, 65535), secure: env.SMTP_SECURE === 'true', user: env.SMTP_USER || '', pass: env.SMTP_PASS || '' };
  // Same rule as routes/auth.js: placeholder or missing SMTP settings mean "do not send", so mail goes to files.
  const smtpReady = Boolean(smtp.host && smtp.user && smtp.pass && !PLACEHOLDER.test(smtp.user) && !PLACEHOLDER.test(smtp.pass));
  return {
    enabled: !OFF.test(String(env.AUTO_DEPLOY_ENABLED ?? '').trim()),
    ttlHours: positive(env.INFRA_AUTO_DESTROY_HOURS, 8, 72),
    warnMinutes: 30,
    maxHourlyCost: env.INFRA_MAX_HOURLY_COST === undefined || String(env.INFRA_MAX_HOURLY_COST).trim() === '' ? 2 : positive(env.INFRA_MAX_HOURLY_COST, null, 100),
    maxPerUser: int(env.AUTO_DEPLOY_MAX_PER_USER, 1, 1, 10),
    maxActive: int(env.AUTO_DEPLOY_MAX_ACTIVE, 1, 1, 20),
    idleAdminHours: 2,
    linkTtlHours: 24,
    sweepSeconds: int(env.AUTO_DEPLOY_SWEEP_SECONDS, 60, 15, 3600),
    adminEmails: list(env.ADMIN_EMAIL),
    publicAppUrl: String(env.PUBLIC_APP_URL || env.FRONTEND_URL || 'http://localhost:5173').replace(/\/+$/, ''),
    kubeContext: env.PROMOTE_KUBE_CONTEXT || '',
    account: env.PROMOTE_AWS_ACCOUNT || '',
    liveUrlWaitSeconds: int(env.AUTO_DEPLOY_LIVE_URL_WAIT_SECONDS, 600, 0, 3600),
    healthPath: /^\/[A-Za-z0-9._~\/-]{0,100}$/.test(env.PROMOTE_HEALTH_PATH || '') ? env.PROMOTE_HEALTH_PATH : '/',
    // The automatic flow lifts the kill-switch file and enables apply only around its own apply/destroy
    // (services/applyLease.js). false = the operator opens the gates by hand (INFRA_APPLY_ENABLED, KILL_SWITCH).
    manageGates: !OFF.test(String(env.AUTO_DEPLOY_MANAGE_GATES ?? '').trim()),
    // Option A: create the shared EKS environment when a confirmed project needs it and it is not running.
    createShared: !OFF.test(String(env.AUTO_DEPLOY_CREATE_SHARED ?? '').trim()),
    sharedHourlyCost: positive(env.SHARED_ENV_HOURLY_COST, 0.53, 50),
    sharedIdleMinutes: int(env.AUTO_DEPLOY_SHARED_IDLE_MINUTES, 30, 5, 1440),
    // AWS profiles whose sign-in is checked before each step (awsLogin.js): the project Terraform (engine) and the
    // Promote push; the shared stack and the EKS kubectl calls use shared.profile (cluster creator = admin).
    infraProfile: /^[A-Za-z0-9_-]{1,64}$/.test(env.INFRA_AWS_PROFILE || '') ? env.INFRA_AWS_PROFILE : 'cloudsentinel-dev',
    promoteProfile: [env.PROMOTE_AWS_PROFILE, env.INFRA_AWS_PROFILE].find(v => /^[A-Za-z0-9_-]{1,64}$/.test(v || '')) || 'cloudsentinel-dev',
    // false: skip the sign-in checks (tests, or a machine with long-lived credentials). Default on.
    checkLogin: !OFF.test(String(env.AUTO_DEPLOY_CHECK_LOGIN ?? '').trim()),
    shared: {
      tfDir: env.SHARED_ENV_TF_DIR || path.join(__dirname, '../../../terraform/environments/aws-demo'),
      varFiles: String(env.SHARED_ENV_VAR_FILES || 'aws-demo.tfvars,local.tfvars').split(',').map(s => s.trim()).filter(f => /^[A-Za-z0-9._-]+\.tfvars$/.test(f)),
      profile: /^[A-Za-z0-9_-]{1,64}$/.test(env.SHARED_ENV_AWS_PROFILE || '') ? env.SHARED_ENV_AWS_PROFILE : 'cloudsentinel-admin',
      alertEmailFile: env.SHARED_ENV_ALERT_EMAIL_FILE || path.join(os.homedir(), '.config', 'cloudsentinel', 'alert-email'),
    },
    mail: {
      smtp, smtpReady,
      from: env.EMAIL_FROM || env.SMTP_FROM || smtp.user || 'CloudSentinel <no-reply@localhost>',
      outboxDir: env.EMAIL_OUTBOX_DIR ? env.EMAIL_OUTBOX_DIR.replace(/^~(?=\/|$)/, os.homedir()) : path.join(os.homedir(), '.cloudsentinel', 'mail-outbox'),
      perRecipientPerHour: int(env.EMAIL_RATE_PER_HOUR, 20, 1, 500),
    },
  };
}

// Startup warnings (server.js logs them once). Emailed links are built from PUBLIC_APP_URL; a localhost base only
// works on the machine that runs the backend.
function startupWarnings(cfg) {
  if (!cfg.enabled) return [];
  const out = [];
  let host = '';
  try { host = new URL(cfg.publicAppUrl).hostname; } catch { out.push('PUBLIC_APP_URL is not a valid URL; links in emails will not work'); }
  if (/^(localhost|127\.0\.0\.1|\[::1\]|::1|0\.0\.0\.0)$/i.test(host)) out.push(`PUBLIC_APP_URL is ${cfg.publicAppUrl}: links in emails only open on this machine. Set PUBLIC_APP_URL to the address users open CloudSentinel at`);
  if (!cfg.mail.smtpReady) out.push(`SMTP is not configured: emails are written to ${cfg.mail.outboxDir} instead of being sent`);
  if (cfg.maxHourlyCost === null) out.push('INFRA_MAX_HOURLY_COST is invalid: every automatic deployment is refused');
  return out;
}

module.exports = { config, startupWarnings };
