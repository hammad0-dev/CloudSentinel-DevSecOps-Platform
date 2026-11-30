// Helpers for the Auto deploy panel (components/AutoDeployPanel.jsx). Pure functions, unit-tested.

// "3 h 12 min" until the auto-destroy time; "due now" once it has passed; null when unknown.
export function countdown(expiresAt, now = Date.now()) {
  const t = Date.parse(expiresAt);
  if (!Number.isFinite(t)) return null;
  const ms = t - now;
  if (ms <= 0) return 'due now';
  const min = Math.ceil(ms / 60000), h = Math.floor(min / 60), m = min % 60;
  return h ? `${h} h ${m} min` : `${m} min`;
}

// "2026-11-29 04:00 UTC (09:00 Asia/Karachi)", same format as the emails.
export function bothZones(value) {
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return '';
  const pk = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Karachi', hour: '2-digit', minute: '2-digit', hour12: false }).format(d);
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC (${pk} Asia/Karachi)`;
}

// An emailed action link opens /cloud?project=<id>&link=<token>. Returns { projectId, token } or null.
export function linkFromSearch(search) {
  const q = new URLSearchParams(search || '');
  const token = q.get('link'), projectId = Number(q.get('project'));
  if (!token || !/^ad1\.[0-9]{1,16}\.[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{43}$/.test(token)) return null;
  return { token, projectId: Number.isSafeInteger(projectId) && projectId > 0 ? projectId : null };
}

// Search string with the link token removed (so it does not stay in the address bar, history or referrers).
export function withoutLink(search) {
  const q = new URLSearchParams(search || '');
  q.delete('link');
  const s = q.toString();
  return s ? `?${s}` : '';
}

// The live load-balancer URL from the API, only if it is a plain http(s)://host[:port] (never a javascript: or other
// scheme link). Returns the URL or null.
export function safeLiveUrl(url) {
  const u = String(url || '');
  return /^https?:\/\/[a-z0-9.-]{4,253}(:[0-9]{1,5})?\/?$/.test(u) ? u : null;
}

// Plain-language text for a refused POST /auto-deploy/links/use (or confirm). status: HTTP status (0/undefined for
// no answer); data: the response body { error, code? }. Known reasons map to fixed text; anything else shows the
// server's own message. Never returns an empty string.
const REFUSALS = {
  SHARED_ENV_DOWN: 'The shared deployment environment is not running, so nothing was deployed. Your confirmation is kept: the deployment waits until the environment is up. You get one email about it.',
  RUN_NOT_ELIGIBLE: 'The latest pipeline run of this project is not eligible for deployment (it did not pass every gate). Fix the findings, run the pipeline again, then confirm.',
  LINK_UNUSABLE: 'This link was already used or has expired. Use the newest email, or confirm from this page.',
  COST_CAP: 'The deployment was refused by the cost cap (INFRA_MAX_HOURLY_COST). Nothing was deployed; ask an administrator to check the cap.',
  NOT_OWNER: 'Only the owner of this project can use this link. Sign in with the account that received the email.',
};
export function linkRefusal(status, data) {
  const code = data?.code, message = typeof data?.error === 'string' ? data.error : '';
  if (REFUSALS[code]) return REFUSALS[code];
  if (/shared EKS environment (is )?not running/i.test(message)) return REFUSALS.SHARED_ENV_DOWN;
  if (/already used|has expired|no longer matches/i.test(message) || status === 410) return REFUSALS.LINK_UNUSABLE;
  if (/INFRA_MAX_HOURLY_COST|over the cap/i.test(message)) return REFUSALS.COST_CAP;
  if (/belongs to another user/i.test(message) || status === 403 || (status === 404 && /Project not found/.test(message))) return REFUSALS.NOT_OWNER;
  if (/^Cannot confirm|latest pipeline run|no pipeline run/i.test(message)) return REFUSALS.RUN_NOT_ELIGIBLE;
  if (message) return message;
  return status ? `The request was refused (HTTP ${status}). Nothing was changed.` : 'The server could not be reached. Nothing was changed.';
}

// Project to show behind an emailed link: /cloud?project=<id>. Returns the id as a string, or '' when absent/invalid.
export function projectFromSearch(search) {
  const id = Number(new URLSearchParams(search || '').get('project'));
  return Number.isSafeInteger(id) && id > 0 ? String(id) : '';
}

// "Shared environment: creating" line for the Auto deploy panel, from GET /auto-deploy/:id/status. null = nothing to say.
export function sharedEnvironmentText(state) {
  const s = state?.sharedEnvironment;
  const d = state?.deployment;
  const status = d?.status === 'DEPLOYING' && d?.sharedEnv === 'creating' ? 'creating' : s?.status;
  if (!status) return null;
  const text = { creating: 'creating (about 20 to 30 minutes), then your project is deployed', running: 'running', 'not running': 'not running; it is created automatically for the next deployment', destroying: 'being destroyed (no deployment uses it)', failed: `failed${s?.phase ? ` at ${s.phase}` : ''}; the next deployment continues from there` }[status] || status;
  return `Shared environment: ${text}`;
}

// Live URL state: never empty. { status: 'ready' | 'pending' | null, url, text }.
export function liveUrlView(deployment) {
  if (!deployment || deployment.status !== 'ACTIVE') return { status: null, url: null, text: null };
  const url = safeLiveUrl(deployment.liveUrl);
  if (url) return { status: 'ready', url, text: null };
  return { status: 'pending', url: null, text: 'Live URL: pending (waiting for the load balancer address)' };
}

// Health of the live URL: "Health: healthy (HTTP 200, checked 2026-...)".
export function healthText(health) {
  if (!health?.status) return null;
  const label = { healthy: 'healthy', unhealthy: 'not healthy yet', pending: 'pending' }[health.status] || 'unknown';
  const detail = [health.detail, health.checkedAt ? `checked ${bothZones(health.checkedAt)}` : null].filter(Boolean).join(', ');
  return `Health: ${label}${detail ? ` (${detail})` : ''}`;
}

// Creation progress (GET /auto-deploy/:id/status -> progress): Plan -> Checks -> Apply -> Platform install -> Deploy
// the app -> Waiting for load balancer, with the current step. Labels and states are fixed here (the API only selects
// them), so nothing from the response is rendered as a label. null = nothing in progress or just finished.
const STEP_LABELS = { plan: 'Plan', checks: 'Checks (Trivy, plan policy, cost cap)', apply: 'Apply', platform: 'Platform install', deploy: 'Deploy the app', load_balancer: 'Waiting for load balancer' };
const STEP_TEXT = { done: 'done', current: 'in progress', failed: 'failed', pending: 'waiting', skipped: 'not needed (shared environment already running)' };
export function progressView(state) {
  const p = state?.progress;
  if (!p || !Array.isArray(p.steps) || !p.steps.length) return null;
  const steps = p.steps.filter((s) => STEP_LABELS[s?.key] && STEP_TEXT[s?.state]).map((s) => ({ key: s.key, label: STEP_LABELS[s.key], state: s.state, text: STEP_TEXT[s.state] }));
  if (!steps.length) return null;
  const counted = steps.filter((s) => s.state !== 'skipped');
  const current = steps.find((s) => s.state === 'current' || s.state === 'failed');
  const position = current ? counted.findIndex((s) => s.key === current.key) + 1 : 0;
  const title = !current ? 'Deployment steps: all done'
    : current.state === 'failed' ? `Stopped at: ${current.label}`
    : `Now: ${current.label} (step ${position} of ${counted.length})`;
  return { steps, title, failed: Boolean(current && current.state === 'failed'), detail: current?.state === 'failed' && typeof p.detail === 'string' ? p.detail : null };
}
