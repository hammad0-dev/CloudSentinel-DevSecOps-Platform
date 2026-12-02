"use strict";
// Applies migration 032 (users: location, timezone, auth_provider, password_login, notify_pipeline_status) for the
// account settings page. Idempotent. Usage: cd backend && npm run migrate:account
const path = require("path");
require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
const fs = require("fs");
const pool = require("../db");

(async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(fs.readFileSync(path.join(__dirname, "../migrations/032_account_settings.sql"), "utf8"));
    await client.query("COMMIT");
    console.log("Account settings migration 032 applied: location, timezone, sign-in method and email preference.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
})().catch((error) => {
  console.error("Account settings migration failed:", error.message);
  process.exitCode = 1;
});
