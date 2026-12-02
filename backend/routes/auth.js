const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const { OAuth2Client } = require("google-auth-library");
const axios = require("axios");
const pool = require("../db");
const auth = require("../middleware/auth");
const { logEvent, clientIp } = require("../services/securityLog");
const { passwordProblems } = require("../services/passwordPolicy");

const router = express.Router();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

const mapDbError = (error) => {
  if (error?.code === "42P01") {
    return "Database tables not found. Run schema.sql first.";
  }
  if (error?.code === "3D000" || error?.code === "ECONNREFUSED") {
    return "Database not reachable. Check DATABASE_URL and PostgreSQL service.";
  }
  if (error?.code === "28P01") {
    return "Database authentication failed. Check DB username/password.";
  }
  return "Server error. Please try again.";
};

const safeUser = (row) => ({
  id: row.id,
  fullName: row.full_name,
  email: row.email,
  avatarUrl: row.avatar_url,
  jobTitle: row.job_title,
  company: row.company,
  createdAt: row.created_at,
  // Migration 032 columns; before it is applied they are undefined and these defaults apply.
  location: row.location ?? null,
  timezone: row.timezone ?? null,
  authProvider: row.auth_provider ?? null,
  passwordLogin: row.password_login ?? true,
  notifyPipelineStatus: row.notify_pipeline_status ?? true,
});

const MISSING_COLUMN = "42703";
const MIGRATION_032 = "Account settings need database migration 032. Run: cd backend && npm run migrate:account";

// New accounts record how they were created. Without migration 032 the old insert is used, so sign-up never breaks.
async function insertUser({ fullName, email, passwordHash, avatarUrl = null, provider }) {
  try {
    return await pool.query(
      "INSERT INTO users (full_name, email, password_hash, avatar_url, auth_provider, password_login) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *",
      [fullName, email, passwordHash, avatarUrl, provider, provider === "password"]
    );
  } catch (error) {
    if (error?.code !== MISSING_COLUMN) throw error;
    return pool.query(
      "INSERT INTO users (full_name, email, password_hash, avatar_url) VALUES ($1,$2,$3,$4) RETURNING *",
      [fullName, email, passwordHash, avatarUrl]
    );
  }
}

// IANA timezone name, normalised to its canonical spelling; null when it is not a zone Intl knows.
function canonicalTimezone(value) {
  try {
    return new Intl.DateTimeFormat("en-US", { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    return null;
  }
}

// Wrong current passwords on change-password: at most 5 per user per 15 minutes (per backend process).
const CHANGE_PASSWORD_LIMIT = 5;
const CHANGE_PASSWORD_WINDOW_MS = 15 * 60 * 1000;
const changePasswordFailures = new Map();
function changePasswordBlocked(userId, now = Date.now()) {
  const entry = changePasswordFailures.get(userId);
  if (!entry || now - entry.first > CHANGE_PASSWORD_WINDOW_MS) return false;
  return entry.count >= CHANGE_PASSWORD_LIMIT;
}
function recordChangePasswordFailure(userId, now = Date.now()) {
  const entry = changePasswordFailures.get(userId);
  if (!entry || now - entry.first > CHANGE_PASSWORD_WINDOW_MS) changePasswordFailures.set(userId, { count: 1, first: now });
  else entry.count += 1;
}

const sendResetEmail = async (email, token) => {
  const resetUrl = `${process.env.FRONTEND_URL || "http://localhost:5173"}/reset-password?token=${token}`;
  const hasPlaceholderConfig =
    !process.env.SMTP_HOST ||
    !process.env.SMTP_USER ||
    !process.env.SMTP_PASS ||
    process.env.SMTP_USER.includes("your_email") ||
    process.env.SMTP_PASS.includes("your_app_password");

  if (hasPlaceholderConfig) {
    // Fallback for local development when SMTP is not configured.
    console.log(`[CloudSentinel] Reset link for ${email}: ${resetUrl}`);
    return { skipped: true, resetUrl };
  }

  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || "false") === "true",
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS,
    },
  });

  await transporter.sendMail({
    from: process.env.SMTP_FROM || process.env.SMTP_USER,
    to: email,
    subject: "CloudSentinel password reset",
    text: `Reset your password: ${resetUrl}\nThis link expires in 1 hour.`,
    html: `<p>Reset your password by clicking the link below:</p><p><a href="${resetUrl}">${resetUrl}</a></p><p>This link expires in 1 hour.</p>`,
  });

  return { skipped: false };
};

router.post("/register", async (req, res) => {
  try {
    const { fullName, email, password } = req.body;
    if (!fullName || !email || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }
    const problems = passwordProblems(password);
    if (problems.length) {
      return res.status(400).json({ error: "The password does not meet the requirements", field: "password", problems });
    }

    const exists = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    if (exists.rows.length) {
      return res.status(409).json({ error: "Email already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const result = await insertUser({ fullName, email, passwordHash, provider: "password" });

    const token = jwt.sign(
      { id: result.rows[0].id, email: result.rows[0].email },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    return res.status(201).json({ token, user: safeUser(result.rows[0]) });
  } catch (error) {
    return res.status(500).json({ error: mapDbError(error) });
  }
});

router.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    const loginFailed = (reason, userId) => {
      logEvent({ level: "warn", event: "auth_login_failed", userId, ip: clientIp(req), detail: { account: String(email).toLowerCase().slice(0, 254), reason } });
      return res.status(401).json({ error: "Invalid credentials" });
    };
    const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
    if (!result.rows.length) return loginFailed("unknown_account");

    const valid = await bcrypt.compare(password, result.rows[0].password_hash);
    if (!valid) return loginFailed("bad_password", result.rows[0].id);

    const token = jwt.sign(
      { id: result.rows[0].id, email: result.rows[0].email },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    return res.json({ token, user: safeUser(result.rows[0]) });
  } catch (error) {
    return res.status(500).json({ error: mapDbError(error) });
  }
});

router.post("/google", async (req, res) => {
  try {
    const { idToken, accessToken } = req.body;
    if (!idToken && !accessToken) {
      return res.status(400).json({ error: "Google token is required" });
    }

    let email = null;
    let fullName = null;
    let avatarUrl = null;

    if (idToken) {
      if (!process.env.GOOGLE_CLIENT_ID) {
        return res.status(500).json({ error: "Google login is not configured on server" });
      }
      const ticket = await googleClient.verifyIdToken({
        idToken,
        audience: process.env.GOOGLE_CLIENT_ID,
      });
      const payload = ticket.getPayload();
      if (!payload?.email) return res.status(400).json({ error: "Google account email is missing" });
      email = payload.email.toLowerCase();
      fullName = payload.name || email.split("@")[0];
      avatarUrl = payload.picture || null;
    } else {
      const profileRes = await axios.get("https://www.googleapis.com/oauth2/v3/userinfo", {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      const payload = profileRes.data || {};
      if (!payload?.email) return res.status(400).json({ error: "Google account email is missing" });
      email = String(payload.email).toLowerCase();
      fullName = payload.name || email.split("@")[0];
      avatarUrl = payload.picture || null;
    }

    let userRes = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
    if (!userRes.rows.length) {
      // Google sign-up: no password the user knows, so a random hash is stored and password_login is false.
      const randomHash = await bcrypt.hash(crypto.randomBytes(32).toString("hex"), 10);
      userRes = await insertUser({ fullName, email, passwordHash: randomHash, avatarUrl, provider: "google" });
    }

    const user = userRes.rows[0];
    const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: "7d" });
    return res.json({ token, user: safeUser(user) });
  } catch (error) {
    if (error?.response?.status === 401 || error?.message?.toLowerCase().includes("token")) {
      logEvent({ level: "warn", event: "auth_google_failed", ip: clientIp(req), detail: { reason: "invalid_token" } });
      return res.status(401).json({ error: "Invalid Google token" });
    }
    return res.status(500).json({ error: "Google login failed" });
  }
});

const allowedGithubRedirectUris = () => {
  const set = new Set();
  if (process.env.GITHUB_OAUTH_REDIRECT_URI) set.add(process.env.GITHUB_OAUTH_REDIRECT_URI.trim());
  const base = process.env.FRONTEND_URL?.replace(/\/$/, "");
  if (base) set.add(`${base}/github/callback`);
  ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:5174", "http://127.0.0.1:5174"].forEach((h) => {
    set.add(`${h}/github/callback`);
  });
  return set;
};

/** No JWT — GitHub redirects back asynchronously; requiring auth caused 401 mid-flow and prevented saving the token */
router.post("/github/exchange", async (req, res) => {
  try {
    const { code, redirect_uri: redirectUriBody } = req.body;
    if (!code) return res.status(400).json({ error: "GitHub authorization code is required" });
    if (!process.env.GITHUB_OAUTH_CLIENT_ID || !process.env.GITHUB_OAUTH_CLIENT_SECRET) {
      return res.status(500).json({ error: "GitHub OAuth is not configured on server" });
    }

    const fallbackRedirect =
      process.env.GITHUB_OAUTH_REDIRECT_URI?.trim() ||
      `${(process.env.FRONTEND_URL || "http://localhost:5173").replace(/\/$/, "")}/github/callback`;
    const redirect_uri = (typeof redirectUriBody === "string" && redirectUriBody.trim()
      ? redirectUriBody.trim()
      : fallbackRedirect);
    const allowed = allowedGithubRedirectUris();
    if (!allowed.has(redirect_uri)) {
      return res.status(400).json({ error: "Invalid redirect_uri for GitHub OAuth" });
    }

    const tokenRes = await axios.post(
      "https://github.com/login/oauth/access_token",
      {
        client_id: process.env.GITHUB_OAUTH_CLIENT_ID,
        client_secret: process.env.GITHUB_OAUTH_CLIENT_SECRET,
        code,
        redirect_uri,
      },
      {
        headers: { Accept: "application/json" },
      }
    );

    const accessToken = tokenRes.data?.access_token;
    if (!accessToken) return res.status(400).json({ error: "Failed to obtain GitHub access token" });

    const userRes = await axios.get("https://api.github.com/user", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });

    return res.json({
      success: true,
      accessToken,
      githubUser: {
        login: userRes.data?.login,
        avatarUrl: userRes.data?.avatar_url,
      },
    });
  } catch (error) {
    return res.status(500).json({ error: "GitHub OAuth exchange failed" });
  }
});

router.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email is required" });

    const userRes = await pool.query("SELECT id, email FROM users WHERE email = $1", [email]);
    // Return success-like response even when user is missing to avoid account enumeration.
    if (!userRes.rows.length) return res.json({ success: true, message: "If this email exists, reset instructions were sent." });

    const user = userRes.rows[0];
    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

    await pool.query("DELETE FROM password_resets WHERE user_id = $1 OR expires_at < NOW() OR used = true", [user.id]);
    await pool.query(
      "INSERT INTO password_resets (user_id, token, expires_at) VALUES ($1, $2, $3)",
      [user.id, token, expiresAt]
    );

    const emailResult = await sendResetEmail(user.email, token);
    return res.json({
      success: true,
      message: "If this email exists, reset instructions were sent.",
      devResetUrl: emailResult.skipped ? emailResult.resetUrl : undefined,
    });
  } catch (error) {
    if (error?.code === "EAUTH") {
      return res.status(500).json({ error: "SMTP authentication failed. Use a valid email/app password." });
    }
    return res.status(500).json({ error: "Forgot password failed. Check SMTP settings or use dev fallback." });
  }
});

router.post("/reset-password", async (req, res) => {
  try {
    const { token, password } = req.body;
    if (!token || !password) return res.status(400).json({ error: "Token and password are required" });
    const problems = passwordProblems(password);
    if (problems.length) {
      return res.status(400).json({ error: "The password does not meet the requirements", field: "password", problems });
    }

    const resetRes = await pool.query(
      "SELECT id, user_id FROM password_resets WHERE token = $1 AND used = false AND expires_at > NOW() ORDER BY created_at DESC LIMIT 1",
      [token]
    );
    if (!resetRes.rows.length) return res.status(400).json({ error: "Invalid or expired reset token" });

    const passwordHash = await bcrypt.hash(password, 10);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, resetRes.rows[0].user_id]);
    // A reset gives a Google account a password it can sign in with.
    await pool.query("UPDATE users SET password_login = TRUE WHERE id = $1", [resetRes.rows[0].user_id]).catch((e) => {
      if (e?.code !== MISSING_COLUMN) throw e;
    });
    await pool.query("UPDATE password_resets SET used = true WHERE id = $1", [resetRes.rows[0].id]);

    return res.json({ success: true, message: "Password reset successful" });
  } catch (error) {
    return res.status(500).json({ error: mapDbError(error) });
  }
});

router.get("/me", auth, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM users WHERE id = $1", [req.user.id]);
    if (!result.rows.length) return res.status(404).json({ error: "User not found" });
    return res.json({ user: safeUser(result.rows[0]) });
  } catch (error) {
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

// Profile fields of the signed-in user. Only the fields present in the body change; an empty optional field is
// cleared. Email is the login identity and cannot be changed here.
router.patch("/profile", auth, async (req, res) => {
  try {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const sets = [];
    const values = [];
    const fields = {};
    const set = (column, value) => {
      values.push(value);
      sets.push(`${column} = $${values.length}`);
    };
    for (const [key, column, required] of [["fullName", "full_name", true], ["jobTitle", "job_title"], ["company", "company"], ["location", "location"]]) {
      if (!(key in body)) continue;
      if (body[key] !== null && typeof body[key] !== "string") { fields[key] = "Must be text"; continue; }
      const value = String(body[key] ?? "").trim();
      if (required && !value) fields[key] = "Required";
      else if (value.length > 100) fields[key] = "At most 100 characters";
      else set(column, value || null);
    }
    if ("timezone" in body) {
      if (body.timezone === null || body.timezone === "") set("timezone", null);
      else {
        const tz = typeof body.timezone === "string" ? canonicalTimezone(body.timezone) : null;
        if (tz) set("timezone", tz);
        else fields.timezone = "Unknown timezone";
      }
    }
    if ("notifyPipelineStatus" in body) {
      if (typeof body.notifyPipelineStatus === "boolean") set("notify_pipeline_status", body.notifyPipelineStatus);
      else fields.notifyPipelineStatus = "Must be true or false";
    }
    if (Object.keys(fields).length) return res.status(400).json({ error: "Some fields are not valid", fields });

    let result;
    if (sets.length) {
      values.push(req.user.id);
      result = await pool.query(`UPDATE users SET ${sets.join(", ")} WHERE id = $${values.length} RETURNING *`, values);
    } else {
      result = await pool.query("SELECT * FROM users WHERE id = $1", [req.user.id]);
    }
    if (!result.rows.length) return res.status(404).json({ error: "User not found" });
    return res.json({ user: safeUser(result.rows[0]) });
  } catch (error) {
    if (error?.code === MISSING_COLUMN) return res.status(503).json({ error: MIGRATION_032 });
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

// Change the password of the signed-in user. Answers 400 (not 401) for a wrong current password, so the client does
// not treat it as an expired session.
router.post("/change-password", auth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (typeof currentPassword !== "string" || !currentPassword || typeof newPassword !== "string" || !newPassword) {
      return res.status(400).json({ error: "Current and new password are required" });
    }
    if (changePasswordBlocked(req.user.id)) {
      return res.status(429).json({ error: "Too many incorrect attempts. Try again in 15 minutes." });
    }
    const problems = passwordProblems(newPassword);
    if (problems.length) {
      return res.status(400).json({ error: "The new password does not meet the requirements", field: "newPassword", problems });
    }
    const found = await pool.query("SELECT * FROM users WHERE id = $1", [req.user.id]);
    if (!found.rows.length) return res.status(404).json({ error: "User not found" });
    const user = found.rows[0];
    if (user.password_login === false) {
      return res.status(409).json({ error: "This account signs in with Google and has no password yet. Use Forgot password on the login page to set one." });
    }
    if (!(await bcrypt.compare(currentPassword, user.password_hash))) {
      recordChangePasswordFailure(req.user.id);
      logEvent({ level: "warn", event: "auth_change_password_failed", userId: req.user.id, ip: clientIp(req), detail: { reason: "bad_current_password" } });
      return res.status(400).json({ error: "Current password is incorrect", field: "currentPassword" });
    }
    if (await bcrypt.compare(newPassword, user.password_hash)) {
      return res.status(400).json({ error: "The new password must be different from the current one", field: "newPassword" });
    }
    const passwordHash = await bcrypt.hash(newPassword, 10);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, req.user.id]);
    await pool.query("UPDATE users SET password_login = TRUE WHERE id = $1", [req.user.id]).catch((e) => {
      if (e?.code !== MISSING_COLUMN) throw e;
    });
    changePasswordFailures.delete(req.user.id);
    logEvent({ level: "info", event: "auth_password_changed", userId: req.user.id, ip: clientIp(req) });
    return res.json({ success: true });
  } catch (error) {
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

// What CloudSentinel emails this user, from the running configuration: the recipient, whether mail leaves the server
// (SMTP) or is written to the outbox folder, the one optional email and the ones that are always sent.
router.get("/notifications", auth, async (req, res) => {
  try {
    const found = await pool.query("SELECT * FROM users WHERE id = $1", [req.user.id]);
    if (!found.rows.length) return res.status(404).json({ error: "User not found" });
    const user = found.rows[0];
    const { config } = require("../services/autoDeploy/config");
    const cfg = config(process.env);
    const deploy = cfg.enabled;
    return res.json({
      recipient: user.email,
      delivery: cfg.mail.smtpReady ? "smtp" : "outbox",
      autoDeployEnabled: deploy,
      optional: [
        {
          id: "notifyPipelineStatus",
          label: "Pipeline results",
          description: deploy
            ? "After every pipeline run: passed, blocked by a security gate, failed or needs a fix, with each stage and a link to the report."
            : "When a run needs a fix: which file and line to change. (Auto deploy is off, so other run results are not emailed.)",
          enabled: user.notify_pipeline_status ?? true,
        },
      ],
      always: [
        { label: "Password reset links", description: "Only when you ask for one on the Forgot password page." },
        ...(deploy ? [
          { label: "Confirm your architecture", description: "When a project's run passes every gate and its architecture needs your confirmation before deploying to AWS EKS." },
          { label: "Deployment started and ready", description: "When a deployment starts, and when its live URL answers, with a destroy link." },
          { label: "Deployment not started, waiting or failed", description: "When a deployment is refused, waits for the shared environment, or fails to apply." },
          { label: "Shared environment being created", description: "When your deployment needs the shared EKS environment, which costs money per hour." },
          { label: "Auto-destroy warning", description: "30 minutes before a deployment is destroyed automatically." },
          { label: "Deployment destroyed or destroy failed", description: "When a deployment is removed, or removing it failed." },
        ] : []),
      ],
    });
  } catch (error) {
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

module.exports = router;
