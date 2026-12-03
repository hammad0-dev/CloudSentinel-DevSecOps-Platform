"use strict";
// Applies migration 033 (threat_models, threats) for Module 3 threat modeling. Idempotent.
// Usage: cd backend && npm run migrate:threat-model   (back up the database first)
const path = require("path");
require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
const fs = require("fs");
const pool = require("../db");

(async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(fs.readFileSync(path.join(__dirname, "../migrations/033_threat_model.sql"), "utf8"));
    await client.query("COMMIT");
    console.log("Threat model migration 033 applied: threat_models and threats.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
})().catch((error) => {
  console.error("Threat model migration failed:", error.message);
  process.exitCode = 1;
});
