"use strict";
// Sends ONE test email through the SMTP settings in backend/.env and prints OK or the error.
// Usage: cd backend && npm run mail:test -- you@example.org
// Never prints credentials: the error text is passed through redact() and any SMTP_USER / SMTP_PASS value is cut
// out of it. Without working SMTP settings nothing is sent (the .eml outbox is not used here).
const path = require("path");

const EMAIL = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;

function safeError(error, smtp) {
  const { redact } = require("../services/autoDeploy/mailer");
  let text = String(error?.message || "unknown error");
  for (const secret of [smtp.pass, smtp.user]) if (secret && secret.length >= 3) text = text.split(secret).join("<redacted>");
  text = redact(text).replace(/\s+/g, " ").slice(0, 400);
  const code = [error?.code, error?.responseCode].filter(Boolean).join(" ");
  return code ? `${code}: ${text}` : text;
}

// Returns the exit code; out/err receive the printed lines (tests capture them).
async function run({ argv = process.argv.slice(2), env = process.env, transport = null, out = console.log, err = console.error } = {}) {
  const { config } = require("../services/autoDeploy/config");
  const { smtpTransport } = require("../services/autoDeploy/mailer");
  const { templates } = require("../services/autoDeploy/emails");
  const to = argv.find(a => !a.startsWith("-"));
  if (!to || !EMAIL.test(to)) { err("Usage: npm run mail:test -- <address>"); return 64; }
  const cfg = config(env);
  if (!cfg.mail.smtpReady && !transport) {
    err("ERROR: SMTP is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS and EMAIL_FROM in backend/.env (placeholder values do not count). Nothing was sent.");
    return 2;
  }
  const t = transport || smtpTransport(cfg.mail.smtp);
  const via = `${cfg.mail.smtp.host}:${cfg.mail.smtp.port}${cfg.mail.smtp.secure ? " (TLS)" : " (STARTTLS when offered)"}`;
  const message = templates.mailTest({ at: new Date(), transport: `SMTP ${cfg.mail.smtp.host}` });
  try {
    await t.sendMail({ from: cfg.mail.from, to, subject: message.subject, text: message.text, html: message.html });
    out(`OK: test email sent to ${to} via ${via}`);
    return 0;
  } catch (e) {
    err(`ERROR: not sent via ${via}: ${safeError(e, cfg.mail.smtp)}`);
    return 1;
  }
}

if (require.main === module) {
  require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
  run().then(code => { process.exitCode = code; });
}

module.exports = { run, safeError };
