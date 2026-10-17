const fs = require("fs");
const path = require("path");
const dotenv = require("dotenv");

// Read the configured URL at registration time so tunnel changes do not
// require restarting the API. Use the same env file as server.js.
function githubWebhookUrl() {
  const envFile = process.env.BACKEND_ENV_FILE || path.join(__dirname, "..", ".env");
  let fileEnv = {};
  try {
    fileEnv = dotenv.parse(fs.readFileSync(envFile));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const raw = String(fileEnv.PUBLIC_URL ?? process.env.PUBLIC_URL ?? "").trim();
  if (!raw) throw new Error("Set PUBLIC_URL in backend/.env to your public backend URL before registering a webhook.");
  const url = new URL(raw);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || url.pathname !== "/") {
    throw new Error("PUBLIC_URL must be an HTTPS origin, for example https://your-domain.ngrok-free.dev.");
  }
  return `${url.origin}/api/webhooks/github`;
}

module.exports = { githubWebhookUrl };
