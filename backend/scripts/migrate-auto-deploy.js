"use strict";
// Applies migrations 027 (auto-deploy tables), 028 (auto deploy on by default for every project) and 029 (shared
// environment and health columns). All are
// idempotent. 028 changes the Promote settings of EVERY existing project, so it runs only with --backed-up.
// Usage: cd backend && npm run migrate:auto-deploy -- --backed-up
const path = require("path");
const fs = require("fs");

const REMINDER = [
  "Migration 028 sets promote_target='eks' and promote_approval='auto_after_gates' for EVERY existing project",
  "(the previous values are kept in table projects_promote_before_028) and makes them the defaults for new projects.",
  "Back up the database first, for example:",
  "  pg_dump -Fc -d cloudsentinel -f cloudsentinel-before-028.dump",
  "Then run: npm run migrate:auto-deploy -- --backed-up",
].join("\n");

const FILES = ["027_auto_deploy.sql", "028_auto_deploy_default.sql", "029_auto_deploy_shared_env.sql"];

async function migrate(client, files = FILES) {
  for (const f of files) await client.query(fs.readFileSync(path.join(__dirname, "../migrations", f), "utf8"));
}

if (require.main === module) {
  console.log(REMINDER.split("\n").slice(0, 4).join("\n"));
  if (!process.argv.includes("--backed-up")) {
    console.error("\nNot applied: re-run with --backed-up once the backup exists.");
    process.exitCode = 2;
  } else {
    require("dotenv").config({ path: process.env.BACKEND_ENV_FILE || path.join(__dirname, "../.env") });
    const pool = require("../db");
    (async () => {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await migrate(client);
        await client.query("COMMIT");
        console.log("\nAuto-deploy migrations 027, 028 and 029 applied.");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
        await pool.end();
      }
    })().catch((error) => { console.error("Auto-deploy migration failed:", error.message); process.exitCode = 1; });
  }
}

module.exports = { migrate, REMINDER, FILES };
