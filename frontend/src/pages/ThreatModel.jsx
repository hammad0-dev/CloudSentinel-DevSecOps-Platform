// Threat modeling (SRS screens M10 / M11, Module 3 FE-1..FE-7). Every value comes from the API:
//   GET  /threat-model/:id/latest               architecture model, attack surface, summary, threats
//   GET  /threat-model/:id/threats/:threatId     one threat with linked findings (detail panel)
//   GET  /threat-model/:id/history               earlier models
//   GET  /threat-model/:id/report.pdf            downloadable report
//   POST /threat-model/:id/run                   run the threat model now
// Filters (severity, STRIDE, status, component) apply instantly to the loaded list; the detail panel steps through
// the filtered list with previous / next and the arrow keys.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, Download, ExternalLink, Play, ShieldAlert, X } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, ProjectSelector, SelectionGate, SeverityBadge, StatusPill, Table, errorText, when } from "../components/ui";
import { BOUNDARY, CATEGORY, KIND, SEVERITY_ORDER, STATUS, STRIDE, componentOptions, diagramLayout, entryPoints, evidenceText, filterThreats, findingLink, neighbours, referenceLink } from "../utils/threatModel";

export function StrideBadges({ stride }) {
  return <span className="inline-flex flex-wrap gap-1">{(stride || []).map((s) => <span key={s} className="stride-badge" title={STRIDE[s]} aria-label={STRIDE[s]}>{s}</span>)}</span>;
}
export function ThreatStatus({ status }) {
  const s = STATUS[status] || { label: status, tone: "muted" };
  return <StatusPill tone={s.tone} title={s.help}>{s.label}</StatusPill>;
}

// FR-10.1: components grouped by trust boundary, flows as arrows with protocol / port, entry points highlighted.
export function ArchitectureDiagram({ model, attackSurface, onSelect, selected }) {
  const layout = useMemo(() => diagramLayout(model), [model]);
  const entries = useMemo(() => entryPoints(attackSurface), [attackSurface]);
  if (!layout.boxes.length) return <p className="text-sm text-[var(--text-secondary)]">No components detected.</p>;
  return <div>
    <div className="diagram-scroll" tabIndex={0} aria-label="Architecture diagram (scrolls sideways on small screens)">
      <svg role="img" aria-labelledby="tm-diagram-title" viewBox={`0 0 ${layout.width} ${layout.height}`} width={layout.width} height={layout.height} className="tm-diagram">
        <title id="tm-diagram-title">Architecture: {layout.boxes.length} components in {layout.cols.length} trust boundaries, {layout.arrows.length} data flows</title>
        <defs>
          <marker id="tm-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" className="tm-arrowhead" /></marker>
          <marker id="tm-arrow-cross" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" className="tm-arrowhead-cross" /></marker>
        </defs>
        {layout.cols.map((c) => <g key={c.id}>
          <rect x={c.x} y={6} width={c.w} height={layout.height - 12} rx={10} className="tm-boundary" />
          <text x={c.x + 12} y={26} className="tm-boundary-label">{c.label.toUpperCase()}</text>
        </g>)}
        {layout.arrows.map((a) => <g key={a.id} data-flow={a.id}>
          <path d={a.d} className={a.crosses ? "tm-flow tm-flow-cross" : "tm-flow"} markerEnd={`url(#${a.crosses ? "tm-arrow-cross" : "tm-arrow"})`} />
          <text x={a.lx} y={a.ly} textAnchor="middle" className="tm-flow-label">{a.label}</text>
        </g>)}
        {layout.boxes.map((b) => {
          const entry = entries.has(b.c.id);
          const cls = `tm-box tm-${b.c.type}${entry ? " tm-entry" : ""}${selected === b.c.id ? " tm-selected" : ""}`;
          return <g key={b.c.id} data-component={b.c.id} className="tm-node" role="button" tabIndex={0} aria-label={`${b.c.name}${entry ? ", public entry point" : ""}. Show its threats.`}
            onClick={() => onSelect?.(b.c.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect?.(b.c.id); } }}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={b.c.type === "data_store" ? 2 : b.c.type === "external_entity" ? 0 : 10} className={cls} />
            {b.c.type === "data_store" ? <line x1={b.x} x2={b.x + b.w} y1={b.y + 6} y2={b.y + 6} className="tm-store-line" /> : null}
            <text x={b.x + 10} y={b.y + 22} className="tm-box-title">{b.c.name.length > 28 ? `${b.c.name.slice(0, 27)}…` : b.c.name}</text>
            <text x={b.x + 10} y={b.y + 40} className="tm-box-sub">{[KIND[b.c.kind] || b.c.kind, b.c.framework, b.c.port ? `:${b.c.port}` : null].filter(Boolean).join(" · ")}</text>
          </g>;
        })}
      </svg>
    </div>
    <ul className="tm-legend" aria-label="Diagram legend">
      <li><span className="lg lg-process" aria-hidden />Process</li>
      <li><span className="lg lg-store" aria-hidden />Data store</li>
      <li><span className="lg lg-entity" aria-hidden />External entity</li>
      <li><span className="lg lg-entry" aria-hidden />Public entry point</li>
      <li><span className="lg lg-cross" aria-hidden />Flow crossing a trust boundary</li>
    </ul>
  </div>;
}

function FlowList({ model }) {
  const byId = new Map((model?.components || []).map((c) => [c.id, c.name]));
  return <details className="text-sm mt-3"><summary className="cursor-pointer text-[var(--accent-blue)]">Data flows as text ({(model?.flows || []).length})</summary>
    <ul className="mt-2 space-y-1">{(model?.flows || []).map((f) => <li key={f.id}>{byId.get(f.from)} → {byId.get(f.to)} <span className="text-[var(--text-secondary)]">· {f.protocol}{f.port ? `:${f.port}` : ""} · {f.carries.join(", ").replace(/_/g, " ")}{f.crossesTrustBoundary ? " · crosses a trust boundary" : ""}</span></li>)}</ul>
  </details>;
}

export function AttackSurface({ surface }) {
  const groups = Object.keys(CATEGORY).map((k) => [k, (surface?.entries || []).filter((e) => e.category === k)]).filter(([, l]) => l.length);
  if (!groups.length) return <p className="text-sm text-[var(--text-secondary)]">No entry points detected.</p>;
  return <div className="space-y-4">{groups.map(([k, list]) => <div key={k}>
    <h3 className="text-sm font-semibold mb-2">{CATEGORY[k]} <span className="text-[var(--text-tertiary)] font-normal">({list.length})</span></h3>
    <ul className="space-y-2">{list.map((e) => <li key={e.id} className="surface-item" data-surface={e.category}>
      <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{e.name}</span>
        <StatusPill tone={e.exposure === "public" ? "warn" : "muted"}>{e.exposure === "build-only" ? "Build only" : e.exposure === "public" ? "Public" : "Internal"}</StatusPill>
        {e.authenticated === false ? <StatusPill tone="warn">No authentication detected</StatusPill> : e.authenticated ? <StatusPill tone="ok">Authentication detected</StatusPill> : null}</div>
      {e.detail ? <p className="text-xs text-[var(--text-secondary)] mt-1">{e.detail}</p> : null}
      {e.evidence?.length ? <p className="text-xs text-[var(--text-tertiary)] mt-1 mono break-all">{e.evidence.map(evidenceText).join(", ")}</p> : null}
      {e.routes?.length ? <details className="mt-1 text-xs"><summary className="cursor-pointer text-[var(--accent-blue)]">Show {e.routes.length} route{e.routes.length === 1 ? "" : "s"}</summary>
        <ul className="mt-1 space-y-0.5">{e.routes.map((r, i) => <li key={i} className="mono break-all">{r.method} {r.path} <span className="text-[var(--text-tertiary)]">{r.file}:{r.line}</span>{r.auth ? <span className="route-flag">auth</span> : null}{r.upload ? <span className="route-flag">upload</span> : null}{r.admin ? <span className="route-flag">admin</span> : null}</li>)}</ul>
      </details> : null}
    </li>)}</ul>
  </div>)}</div>;
}

// M11: threat detail with previous / next through the filtered list and arrow-key navigation.
export function ThreatDetail({ projectId, threat: base, list, onNavigate, onClose }) {
  const [full, setFull] = useState(null), [error, setError] = useState("");
  const panel = useRef(null);
  const nav = neighbours(list, base.id);
  useEffect(() => {
    const c = new AbortController(); setFull(null); setError("");
    api.get(`/threat-model/${projectId}/threats/${base.id}`, { signal: c.signal }).then((r) => setFull(r.data.threat)).catch((e) => { if (!c.signal.aborted) setError(errorText(e, "Threat details could not be loaded.")); });
    return () => c.abort();
  }, [projectId, base.id]);
  useEffect(() => { panel.current?.focus(); }, [base.id]);
  useEffect(() => {
    const onKey = (e) => {
      if (["INPUT", "SELECT", "TEXTAREA"].includes(e.target?.tagName)) return;
      if (e.key === "ArrowRight" && nav.next) { e.preventDefault(); onNavigate(nav.next.id); }
      else if (e.key === "ArrowLeft" && nav.prev) { e.preventDefault(); onNavigate(nav.prev.id); }
      else if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [nav.next, nav.prev, onNavigate, onClose]);
  const t = full || base;
  const execId = full?.model?.statusExecutionId || null;
  return <div className="tm-overlay" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <section ref={panel} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby="tm-detail-title" className="tm-panel card" data-threat={t.id}>
      <header className="flex items-start justify-between gap-3 mb-3">
        <div className="min-w-0">
          <p className="text-xs text-[var(--text-tertiary)] mono">{t.ruleId} · threat {nav.index + 1} of {nav.total}</p>
          <h2 id="tm-detail-title" className="text-lg font-semibold mt-1">{t.title}</h2>
          <div className="flex flex-wrap items-center gap-2 mt-2"><SeverityBadge severity={t.severity} /><ThreatStatus status={t.status} /><StrideBadges stride={t.stride} /></div>
        </div>
        <button className="secondary-btn p-1.5" onClick={onClose} aria-label="Close threat details"><X size={16} aria-hidden /></button>
      </header>
      <div className="flex items-center justify-between gap-2 mb-4">
        <button className="secondary-btn inline-flex items-center gap-1 text-xs" disabled={!nav.prev} onClick={() => nav.prev && onNavigate(nav.prev.id)}><ChevronLeft size={14} aria-hidden />Previous</button>
        <span className="text-xs text-[var(--text-tertiary)] hidden sm:inline">Arrow keys move through the list</span>
        <button className="secondary-btn inline-flex items-center gap-1 text-xs" disabled={!nav.next} onClick={() => nav.next && onNavigate(nav.next.id)}>Next<ChevronRight size={14} aria-hidden /></button>
      </div>
      {error ? <p role="alert" className="text-sm text-[var(--bad-text)] mb-3">{error}</p> : null}
      <dl className="tm-facts">
        <div><dt>Affected component</dt><dd>{t.componentName}{full?.component ? <span className="text-[var(--text-secondary)]"> · {KIND[full.component.kind] || full.component.kind} · {BOUNDARY[full.component.boundary]}{full.component.public ? " · public" : ""}</span> : null}</dd></div>
        <div><dt>STRIDE</dt><dd>{(t.stride || []).map((s) => STRIDE[s]).join(", ")}</dd></div>
        <div><dt>Severity</dt><dd><span data-testid="severity-breakdown">Likelihood {t.likelihoodScore} × impact {t.impactScore} = {t.likelihoodScore * t.impactScore}</span><span className="block text-xs text-[var(--text-secondary)]">{t.severityExplanation}</span></dd></div>
        <div><dt>Description</dt><dd>{t.description}</dd></div>
        <div><dt>Impact</dt><dd>{t.impact}</dd></div>
      </dl>
      <h3 className="tm-h">Mitigation</h3>
      <ol className="list-decimal pl-5 space-y-1 text-sm">{(t.mitigation || []).map((m, i) => <li key={i}>{m}</li>)}</ol>
      <h3 className="tm-h">Pipeline controls</h3>
      <p className="text-sm">{t.controlNames?.length ? t.controlNames.join(", ") : "No CloudSentinel control covers this threat."}</p>
      <p className="text-xs text-[var(--text-secondary)] mt-1">{STATUS[t.status]?.help}{execId ? ` Statuses from pipeline run #${execId}.` : ""}</p>
      <h3 className="tm-h">Linked scan findings</h3>
      {t.linkedFindings?.length ? <ul className="space-y-1 text-sm">{t.linkedFindings.map((f, i) => { const to = findingLink(f, projectId, execId); return <li key={i} className="break-words">
        <SeverityBadge severity={f.severity} /> <span className="font-medium">{f.source}</span> {f.title} <span className="mono text-xs text-[var(--text-secondary)]">{f.location}</span>
        {to ? <> · <Link className="text-[var(--accent-blue)]" to={to}>Open results</Link></> : null}</li>; })}</ul>
        : <p className="text-sm text-[var(--text-secondary)]">None.</p>}
      <h3 className="tm-h">Evidence</h3>
      <ul className="space-y-1 text-sm">{(t.evidence || []).map((e, i) => <li key={i} className="mono break-all">{evidenceText(e)}{e.note ? <span className="text-[var(--text-secondary)] font-sans"> · {e.note}</span> : null}</li>)}</ul>
      <h3 className="tm-h">References</h3>
      <p className="text-sm flex flex-wrap gap-2">{(t.references || []).map((r) => { const href = referenceLink(r); return href ? <a key={r} href={href} target="_blank" rel="noreferrer" className="text-[var(--accent-blue)] inline-flex items-center gap-1">{r}<ExternalLink size={11} aria-hidden /></a> : <span key={r}>{r}</span>; })}</p>
    </section>
  </div>;
}

const EMPTY_FILTERS = { severity: "", stride: "", status: "", component: "" };

export function ThreatModelView({ projectId, data, history, running, downloading, actionError }) {
  const [params, setParams] = useSearchParams();
  const filters = { severity: params.get("severity") || "", stride: params.get("stride") || "", status: params.get("status") || "", component: params.get("component") || "" };
  const setFilter = (k, v) => { const next = new URLSearchParams(params); if (v) next.set(k, v); else next.delete(k); next.delete("threat"); setParams(next, { replace: true }); };
  const clear = () => { const next = new URLSearchParams(params); for (const k of Object.keys(EMPTY_FILTERS)) next.delete(k); setParams(next, { replace: true }); };
  const m = data.model, threats = data.threats || [];
  const shown = useMemo(() => filterThreats(threats, filters), [threats, filters.severity, filters.stride, filters.status, filters.component]); // eslint-disable-line react-hooks/exhaustive-deps
  const openId = params.get("threat");
  const open = openId ? threats.find((t) => String(t.id) === openId) : null;
  const setOpen = (id) => { const next = new URLSearchParams(params); if (id) next.set("threat", id); else next.delete("threat"); setParams(next, { replace: !!openId && !!id }); };
  const s = m.summary || {};
  const counts = (key, v) => Number(s[key]?.[v] || 0);
  const any = Object.values(filters).some(Boolean);
  return <div className="space-y-4">
    <p className="text-xs text-[var(--text-secondary)]" data-testid="model-meta">
      Model #{m.id} · {when(m.createdAt)} · {m.trigger === "pipeline" ? <>from <Link className="text-[var(--accent-blue)]" to={`/projects/${projectId}/executions/${m.executionId}/report`}>pipeline run #{m.executionId}</Link></> : "run on demand"}
      {" · "}architecture: <b>{m.architecture}</b>{s.commit ? ` · commit ${s.commit.slice(0, 12)}` : ""}
      {" · "}{s.statusExecutionId ? `statuses from run #${s.statusExecutionId}` : "statuses pending until a pipeline run"}
    </p>
    {s.partial || (s.notes || []).length ? <div role="note" className="card p-3 text-sm border-[color-mix(in_srgb,var(--warn)_40%,transparent)]"><b className="text-[var(--warn)]">Partial model.</b> {(s.notes || []).join(" ")}</div> : null}
    {data.lastAttempt ? <p role="alert" className="text-sm text-[var(--bad-text)]">Latest attempt {data.lastAttempt.status.toLowerCase()} ({when(data.lastAttempt.createdAt)}): {data.lastAttempt.error}. Showing the last completed model.</p> : null}
    {actionError ? <p role="alert" className="text-sm text-[var(--bad-text)]">{actionError}</p> : null}

    <KpiGrid>
      <Kpi label="Threats" icon={ShieldAlert} value={threats.length} />
      {SEVERITY_ORDER.map((k) => <Kpi key={k} label={k[0] + k.slice(1).toLowerCase()} value={counts("bySeverity", k)} tone={counts("bySeverity", k) ? k.toLowerCase() : undefined} />)}
      <Kpi label="Not covered" value={counts("byStatus", "NOT_COVERED")} tone={counts("byStatus", "NOT_COVERED") ? "warn" : undefined} hint="No pipeline stage checks these" />
    </KpiGrid>

    <div className="grid lg:grid-cols-2 gap-4">
      <Card title="By STRIDE category" subtitle="Select a category to filter the threats">
        <ul className="space-y-1" data-testid="stride-summary">{Object.entries(STRIDE).map(([k, name]) => <li key={k}>
          <button className={`summary-row ${filters.stride === k ? "summary-row-on" : ""}`} aria-pressed={filters.stride === k} onClick={() => setFilter("stride", filters.stride === k ? "" : k)}>
            <span className="inline-flex items-center gap-2"><span className="stride-badge" aria-hidden>{k}</span>{name}</span><span className="tabular-nums">{counts("byStride", k)}</span></button></li>)}</ul>
      </Card>
      <Card title="By status" subtitle="After the pipeline run: does a stage confirm or cover the threat?">
        <ul className="space-y-1" data-testid="status-summary">{Object.entries(STATUS).map(([k, v]) => <li key={k}>
          <button className={`summary-row ${filters.status === k ? "summary-row-on" : ""}`} aria-pressed={filters.status === k} onClick={() => setFilter("status", filters.status === k ? "" : k)}>
            <span className="inline-flex items-center gap-2"><StatusPill tone={v.tone}>{v.label}</StatusPill><span className="text-xs text-[var(--text-secondary)] hidden md:inline">{v.help}</span></span><span className="tabular-nums">{counts("byStatus", k)}</span></button></li>)}</ul>
      </Card>
    </div>

    <Card title="Architecture" subtitle="Components by trust boundary, detected from the repository. Select a component to show its threats.">
      <ArchitectureDiagram model={m.model} attackSurface={m.attackSurface} selected={filters.component} onSelect={(id) => setFilter("component", filters.component === id ? "" : id)} />
      <FlowList model={m.model} />
    </Card>

    <Card title="Threats" subtitle={`${shown.length} of ${threats.length} shown`} actions={any ? <button className="secondary-btn text-xs" onClick={clear}>Clear filters</button> : null}>
      <div className="tm-filters">
        <label>Severity<select aria-label="Severity" className="input" value={filters.severity} onChange={(e) => setFilter("severity", e.target.value)}><option value="">All severities</option>{SEVERITY_ORDER.map((v) => <option key={v} value={v}>{v[0] + v.slice(1).toLowerCase()}</option>)}</select></label>
        <label>STRIDE<select aria-label="STRIDE category" className="input" value={filters.stride} onChange={(e) => setFilter("stride", e.target.value)}><option value="">All categories</option>{Object.entries(STRIDE).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label>Status<select aria-label="Status" className="input" value={filters.status} onChange={(e) => setFilter("status", e.target.value)}><option value="">All statuses</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></label>
        <label>Component<select aria-label="Component" className="input" value={filters.component} onChange={(e) => setFilter("component", e.target.value)}><option value="">All components</option>{componentOptions(m.model, threats).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
      </div>
      <Table label="Threats" rows={shown} empty="No threats match these filters." columns={[
        { key: "title", label: "Threat", render: (t) => <button className="text-left font-medium hover:underline text-[var(--text-primary)]" onClick={() => setOpen(t.id)}>{t.title}<span className="block text-xs text-[var(--text-tertiary)] mono">{t.ruleId}</span></button> },
        { key: "stride", label: "STRIDE", render: (t) => <StrideBadges stride={t.stride} /> },
        { key: "component", label: "Component", render: (t) => <span className="text-sm">{t.componentName}</span> },
        { key: "severity", label: "Severity", render: (t) => <SeverityBadge severity={t.severity} /> },
        { key: "status", label: "Status", render: (t) => <ThreatStatus status={t.status} /> },
        { key: "controls", label: "Controls", render: (t) => <span className="text-xs text-[var(--text-secondary)]">{t.controlNames?.join(", ") || "None"}</span> },
      ]} />
    </Card>

    <Card title="Attack surface" subtitle="Entry points with the file that declares them">
      <AttackSurface surface={m.attackSurface} />
    </Card>

    {history?.length ? <Card title="History" subtitle="Earlier threat models of this project">
      <Table label="Threat model history" rows={history} columns={[
        { key: "id", label: "Model", render: (h) => <span className="mono">#{h.id}</span> },
        { key: "when", label: "Created", render: (h) => when(h.createdAt) },
        { key: "trigger", label: "Trigger", render: (h) => (h.trigger === "pipeline" ? `Pipeline run #${h.executionId ?? "—"}` : "On demand") },
        { key: "status", label: "Result", render: (h) => <span>{h.status === "COMPLETED" ? `${h.threatCount} threats` : <span className="text-[var(--bad-text)]">{h.status.toLowerCase()}: {h.error}</span>}</span> },
        { key: "sev", label: "Severity", render: (h) => <span className="flex flex-wrap gap-1">{SEVERITY_ORDER.filter((k) => h.summary?.bySeverity?.[k]).map((k) => <SeverityBadge key={k} severity={k} count={h.summary.bySeverity[k]} />)}</span> },
      ]} />
    </Card> : null}

    {open ? <ThreatDetail projectId={projectId} threat={open} list={shown.some((t) => t.id === open.id) ? shown : threats} onNavigate={setOpen} onClose={() => setOpen(null)} /> : null}
    <span className="sr-only" aria-live="polite">{running ? "Running the threat model" : downloading ? "Preparing the report" : ""}</span>
  </div>;
}

export default function ThreatModel() {
  const { id: routeId } = useParams();
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const { projectId } = selection;
  const [data, setData] = useState(null), [history, setHistory] = useState([]), [loading, setLoading] = useState(false), [error, setError] = useState("");
  const [running, setRunning] = useState(false), [downloading, setDownloading] = useState(false), [actionError, setActionError] = useState(""), [revision, setRevision] = useState(0);

  const load = useCallback(async (signal) => {
    if (!projectId) return;
    setLoading(true); setError("");
    try {
      const [latest, hist] = await Promise.all([
        api.get(`/threat-model/${projectId}/latest`, { signal }).then((r) => r.data),
        api.get(`/threat-model/${projectId}/history`, { signal }).then((r) => r.data.history || []).catch(() => []),
      ]);
      setData(latest); setHistory(hist);
    } catch (e) { if (!signal.aborted) { setData(null); setError(errorText(e, "The threat model could not be loaded.")); } }
    finally { if (!signal.aborted) setLoading(false); }
  }, [projectId]);
  useEffect(() => { setData(null); const c = new AbortController(); load(c.signal); return () => c.abort(); }, [load, revision]);

  const run = async () => {
    setRunning(true); setActionError("");
    try { await api.post(`/threat-model/${projectId}/run`); setRevision((n) => n + 1); }
    catch (e) { setActionError(errorText(e, "The threat model could not be run.")); setRevision((n) => n + 1); }
    finally { setRunning(false); }
  };
  const download = async () => {
    setDownloading(true); setActionError("");
    try {
      const r = await api.get(`/threat-model/${projectId}/report.pdf`, { responseType: "blob" });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement("a");
      a.href = url; a.download = `cloudsentinel-threat-model-p${projectId}-m${data?.model?.id || "latest"}.pdf`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setActionError(e.response?.status === 404 ? "No threat model to report yet." : "The report could not be downloaded."); }
    finally { setDownloading(false); }
  };

  if (routeId) return <Navigate to={`/threat-model?project=${encodeURIComponent(routeId)}`} replace />;
  const has = !!data?.model;
  return <div className="space-y-4">
    <PageHeader title="Threat model" subtitle="STRIDE analysis of the repository: architecture, attack surface and threats mapped to the pipeline's controls"
      selector={<ProjectSelector selection={selection} />}
      actions={<>
        <button className="primary-btn inline-flex items-center gap-1.5" disabled={!projectId || running} onClick={run}><Play size={14} aria-hidden />{running ? "Running…" : "Run threat model"}</button>
        <button className="secondary-btn inline-flex items-center gap-1.5" disabled={!has || downloading} onClick={download}><Download size={14} aria-hidden />{downloading ? "Preparing…" : "Download report"}</button>
      </>} />
    <SelectionGate selection={selection}>
      {error ? <ErrorState message={error} onRetry={() => setRevision((n) => n + 1)} /> : null}
      {loading && !data ? <Loading label="Loading the threat model…" rows={5} /> : null}
      {!loading && data && !has ? <>
        {data.lastAttempt ? <p role="alert" className="text-sm text-[var(--bad-text)]">Last attempt {data.lastAttempt.status.toLowerCase()}: {data.lastAttempt.error}</p> : null}
        {actionError ? <p role="alert" className="text-sm text-[var(--bad-text)]">{actionError}</p> : null}
        <Empty title="No threat model yet" message="The threat model runs as the first stage of every pipeline run. You can also run it now: CloudSentinel reads the repository's manifests, Dockerfile, Kubernetes and Terraform files and routes, and applies STRIDE rules to them."
          action={<button className="primary-btn inline-flex items-center gap-1.5" disabled={running} onClick={run}><Play size={14} aria-hidden />{running ? "Running…" : "Run threat model"}</button>} />
      </> : null}
      {has ? <ThreatModelView projectId={projectId} data={data} history={history} running={running} downloading={downloading} actionError={actionError} /> : null}
    </SelectionGate>
  </div>;
}
