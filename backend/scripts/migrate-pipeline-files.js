"use strict";
// Applies migration 030 (pipeline_executions file_sources and needs_fix: existing/generated files and the NEEDS_FIX result).
// Idempotent (ADD COLUMN IF NOT EXISTS, guarded constraints). Usage: cd backend && npm run migrate:pipeline-files
const path = require("path");
require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
const fs = require("fs");
const pool = require("../db");

(async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(fs.readFileSync(path.join(__dirname, "../migrations/030_pipeline_file_validation.sql"), "utf8"));
    await client.query("COMMIT");
    console.log("Pipeline file validation migration 030 applied: runs record existing/generated files and NEEDS_FIX details.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
})().catch((error) => {
  console.error("Pipeline file validation migration failed:", error.message);
  process.exitCode = 1;
});
