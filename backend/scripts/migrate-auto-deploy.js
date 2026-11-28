"use strict";
// Applies migration 027 (auto-deploy tables). Additive and idempotent (CREATE ... IF NOT EXISTS).
// Usage: cd backend && npm run migrate:auto-deploy
const path = require("path");
require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
const fs = require("fs");
const pool = require("../db");

(async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(fs.readFileSync(path.join(__dirname, "../migrations/027_auto_deploy.sql"), "utf8"));
    await client.query("COMMIT");
    console.log("Auto-deploy migration 027 applied.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
})().catch((error) => {
  console.error("Auto-deploy migration failed:", error.message);
  process.exitCode = 1;
});
