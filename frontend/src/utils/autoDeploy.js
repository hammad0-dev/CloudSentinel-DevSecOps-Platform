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
