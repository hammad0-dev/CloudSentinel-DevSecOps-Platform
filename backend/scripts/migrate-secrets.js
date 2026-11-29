"use strict";
// Applies migrations 025 (secret_policies) and 031 (members, type policies, rotation history, expiry notices,
// alert acknowledgement). Metadata only.
// Idempotent (CREATE TABLE IF NOT EXISTS). Usage: cd backend && npm run migrate:secrets
const path = require("path");
require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
const fs = require("fs");
const FILES = ["025_secret_policies.sql", "031_secrets_roles_rotation_alert_ack.sql"];
const pool = require("../db");

(async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const f of FILES) await client.query(fs.readFileSync(path.join(__dirname, "../migrations", f), "utf8"));
    await client.query("COMMIT");
    console.log("Secret migrations 025 and 031 applied: policies, type policies, members, rotations, expiry notices, alert acknowledgement.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
})().catch((error) => {
  console.error("Secret policy migration failed:", error.message);
  process.exitCode = 1;
});
