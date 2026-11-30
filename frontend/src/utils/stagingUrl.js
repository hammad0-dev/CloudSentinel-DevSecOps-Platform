// Build browser links from backend-managed per-project port forwards.
export function getBrowserStagingUrl(value, browserPort) {
  if (Number.isInteger(browserPort) && browserPort > 0 && browserPort <= 65535) {
    const api = new URL(import.meta.env.VITE_API_BASE_URL || "http://localhost:3000/api", window.location.origin);
    // The same host used to reach the backend exposes the forwarded service.
    api.protocol = "http:";
    api.port = String(browserPort);
    api.pathname = "/";
    api.search = "";
    api.hash = "";
    return api.href;
  }
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) ? url.href : null;
  } catch { return null; }
}
