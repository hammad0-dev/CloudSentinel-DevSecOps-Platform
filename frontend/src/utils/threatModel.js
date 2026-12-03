// Module 3 view helpers (pure): labels, filters, diagram layout and links for the threat model page.
export const STRIDE = { S: "Spoofing", T: "Tampering", R: "Repudiation", I: "Information disclosure", D: "Denial of service", E: "Elevation of privilege" };
export const STATUS = {
  CONFIRMED: { label: "Confirmed", tone: "bad", help: "A scan finding from the pipeline run matches this threat." },
  MITIGATED: { label: "Mitigated", tone: "ok", help: "A mapped pipeline control ran and found nothing matching." },
  NOT_COVERED: { label: "Not covered", tone: "warn", help: "No pipeline stage checks this threat: review it manually." },
  PENDING: { label: "Pending", tone: "muted", help: "The mapped pipeline controls have not run yet for this model." },
};
export const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const BOUNDARY = { internet: "Internet", build: "Build (CI)", cluster: "Cluster", data: "Data tier" };
export const KIND = {
  user: "User", github: "GitHub", ci_pipeline: "CI/CD pipeline", frontend: "Frontend", backend: "Backend", container: "Container",
  k8s_service: "Kubernetes service", load_balancer: "Load balancer", database: "Database", secret_store: "Secret store",
};
export const CATEGORY = { public_endpoint: "Public endpoints", internal_endpoint: "Internal endpoints", api_routes: "API routes", container_interface: "Container interfaces", database_port: "Database ports", ci_webhook: "CI / webhook entry" };

// filters: { severity, stride, status, component } ("" = all)
export function filterThreats(threats, filters = {}) {
  return (threats || []).filter((t) => (!filters.severity || t.severity === filters.severity)
    && (!filters.stride || (t.stride || []).includes(filters.stride))
    && (!filters.status || t.status === filters.status)
    && (!filters.component || t.componentId === filters.component));
}

// Components a threat can point at (component or flow id), for the component filter.
export function componentOptions(model, threats) {
  const names = new Map();
  for (const t of threats || []) if (!names.has(t.componentId)) names.set(t.componentId, t.componentName);
  return [...names.entries()].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
}

// Previous / next in the filtered list (FR-11.5).
export function neighbours(list, id) {
  const i = (list || []).findIndex((t) => String(t.id) === String(id));
  return { index: i, total: (list || []).length, prev: i > 0 ? list[i - 1] : null, next: i >= 0 && i < list.length - 1 ? list[i + 1] : null };
}

export function evidenceText(e) {
  return `${e.file}${e.line ? `:${e.line}` : ""}`;
}

// Where a linked scan finding is shown in the app.
export function findingLink(f, projectId, executionId) {
  const q = executionId ? `?projectId=${projectId}&executionId=${executionId}` : "";
  return ({
    SAST: `/projects/${projectId}/sast${q}`,
    DAST: `/projects/${projectId}/dast${q}`,
    ACTIVE_DAST: `/projects/${projectId}/dast${q}`,
    DEPENDENCY: `/results/dependencies?project=${projectId}`,
    IAC: `/results/iac?project=${projectId}`,
    IMAGE: `/projects/${projectId}/image`,
    KYVERNO: `/kubernetes?project=${projectId}`,
  })[f.source] || null;
}

export function referenceLink(ref) {
  const cwe = /^CWE-(\d+)$/i.exec(ref);
  if (cwe) return `https://cwe.mitre.org/data/definitions/${cwe[1]}.html`;
  const owasp = /^A(\d{2}):2021$/.exec(ref);
  if (owasp) return "https://owasp.org/Top10/";
  return null;
}

// Public entry points: components named by a public attack-surface entry.
export function entryPoints(attackSurface) {
  return new Set((attackSurface?.entries || []).filter((e) => e.exposure === "public" && e.component).map((e) => e.component));
}

// Diagram layout: one column per trust boundary (internet, build, cluster, data), boxes stacked in each column.
const ORDER = ["internet", "build", "cluster", "data"];
const KIND_ORDER = ["user", "github", "ci_pipeline", "load_balancer", "k8s_service", "frontend", "backend", "container", "database", "secret_store"];
export function diagramLayout(model, { colW = 230, boxW = 186, boxH = 54, gapY = 26, top = 44, pad = 14 } = {}) {
  const comps = model?.components || [];
  const cols = ORDER.filter((b) => comps.some((c) => c.boundary === b));
  const boxes = new Map();
  let maxRows = 0;
  cols.forEach((b, ci) => {
    const list = comps.filter((c) => c.boundary === b).sort((x, y) => KIND_ORDER.indexOf(x.kind) - KIND_ORDER.indexOf(y.kind));
    maxRows = Math.max(maxRows, list.length);
    list.forEach((c, ri) => boxes.set(c.id, { x: ci * colW + (colW - boxW) / 2, y: top + ri * (boxH + gapY), w: boxW, h: boxH, c, col: ci }));
  });
  const width = Math.max(cols.length * colW, colW);
  const height = top + maxRows * (boxH + gapY) + pad;
  const arrows = (model?.flows || []).map((f) => {
    const a = boxes.get(f.from), b = boxes.get(f.to);
    if (!a || !b) return null;
    let x1, y1, x2, y2, d;
    if (a.col < b.col) { x1 = a.x + a.w; y1 = a.y + a.h / 2; x2 = b.x; y2 = b.y + b.h / 2; const mx = (x1 + x2) / 2; d = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`; }
    else if (a.col > b.col) { x1 = a.x; y1 = a.y + a.h / 2 + 8; x2 = b.x + b.w; y2 = b.y + b.h / 2 + 8; const mx = (x1 + x2) / 2; d = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`; }
    else { const down = a.y < b.y; x1 = a.x + a.w / 2 + (down ? 0 : 20); y1 = down ? a.y + a.h : a.y; x2 = b.x + b.w / 2 + (down ? 0 : 20); y2 = down ? b.y : b.y + b.h; d = `M${x1},${y1} L${x2},${y2}`; }
    const proto = f.protocol === "kubernetes-api" ? "k8s" : f.protocol;
    return { id: f.id, d, label: `${proto}${f.port && proto !== "k8s" ? `:${f.port}` : ""}`, lx: (x1 + x2) / 2, ly: (y1 + y2) / 2 - 4, crosses: !!f.crossesTrustBoundary, flow: f };
  }).filter(Boolean);
  return { cols: cols.map((b, i) => ({ id: b, label: BOUNDARY[b], x: i * colW + 6, w: colW - 12 })), boxes: [...boxes.values()], arrows, width, height };
}
