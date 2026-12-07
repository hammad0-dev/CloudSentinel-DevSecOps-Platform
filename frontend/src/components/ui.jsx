// CloudSentinel design kit: one look for every page. Cards, KPI tiles, badges, percent bars, the pipeline stage
// timeline, the project selector and the loading / empty / error states. Presentational only: every value shown
// comes from the caller (real API data); a missing value is rendered as an explicit "not reported" state.
import { AlertTriangle, CheckCircle2, ChevronRight, Circle, Inbox, Info, Loader2, RefreshCw, XCircle } from "lucide-react";
import { Component } from "react";
import { Link } from "react-router-dom";

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const SEV_ALIAS = { MAJOR: "HIGH", MINOR: "MEDIUM", BLOCKER: "CRITICAL", INFORMATIONAL: "INFO", NONE: "INFO" };
export const normalizeSeverity = (s) => {
  const v = String(s || "").toUpperCase();
  return SEV_ALIAS[v] || (SEVERITIES.includes(v) ? v : "UNKNOWN");
};
const SEV_CLASS = {
  CRITICAL: "sev sev-critical", HIGH: "sev sev-high", MEDIUM: "sev sev-medium", LOW: "sev sev-low", INFO: "sev sev-info", UNKNOWN: "sev sev-info",
};

export function SeverityBadge({ severity, count }) {
  const s = normalizeSeverity(severity);
  return <span className={SEV_CLASS[s]} data-severity={s}>{s === "UNKNOWN" ? "Unknown" : s[0] + s.slice(1).toLowerCase()}{count !== undefined ? <b className="ml-1">{count}</b> : null}</span>;
}

// tone: ok | warn | bad | info | muted | run
const TONE = { ok: "pill pill-ok", warn: "pill pill-warn", bad: "pill pill-bad", info: "pill pill-info", muted: "pill pill-muted", run: "pill pill-run" };
export function StatusPill({ tone = "muted", children, title }) {
  return <span className={TONE[tone] || TONE.muted} title={title}>{tone === "run" ? <Loader2 size={11} className="animate-spin" aria-hidden /> : null}{children}</span>;
}

export function Card({ title, subtitle, actions, children, className = "", id, as: Tag = "section" }) {
  return <Tag id={id} className={`card p-4 md:p-5 min-w-0 ${className}`}>
    {(title || actions) && <div className="flex flex-wrap items-start justify-between gap-2 mb-3">
      <div className="min-w-0">{title && <h2 className="card-title">{title}</h2>}{subtitle && <p className="text-xs text-[var(--text-secondary)] mt-0.5">{subtitle}</p>}</div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>}
    {children}
  </Tag>;
}

export function Kpi({ label, value, hint, tone, to, icon: Icon }) {
  const body = <>
    <div className="flex items-center justify-between gap-2"><p className="kpi-label">{label}</p>{Icon ? <Icon size={15} className="text-[var(--text-tertiary)]" aria-hidden /> : null}</div>
    <p className={`kpi-value whitespace-nowrap leading-tight ${tone ? `tone-${tone}` : ""}`}>{value === null || value === undefined ? <span className="text-[var(--text-tertiary)] text-base font-medium">Not reported</span> : value}</p>
    {hint ? <p className="text-xs text-[var(--text-secondary)] mt-1">{hint}</p> : null}
  </>;
  return to ? <Link to={to} className="card kpi p-4 block min-w-0 hover:border-[var(--accent-blue)]">{body}</Link> : <div className="card kpi p-4 min-w-0">{body}</div>;
}

// "How this is calculated" for the one security score (backend/services/governance/securityScore.js).
export function ScoreInfo({ score }) {
  if (!score) return null;
  const per = (score.perProject || []).filter((p) => p.value !== null);
  return <details className="score-info text-xs mt-1" data-score-info>
    <summary className="cursor-pointer text-[var(--accent-blue)] inline-flex items-center gap-1"><Info size={12} aria-hidden />How this is calculated</summary>
    <div className="mt-2 space-y-1 text-[var(--text-secondary)]">
      <p>Each scanned project starts at 100: minus 25 per open Critical, 10 per High, 2 per Medium (at most 20) and 0.5 per Low (at most 5). The score is the average over scanned projects.</p>
      <p>A project without Critical or High findings scores at least 75. Resolved and false-positive findings do not count.</p>
      <p>Coverage: {score.assessedSlots}/{score.totalSlots} scanner results complete{score.partialCoverage ? " (partial: missing scans are not scored, not counted as clean)" : ""}.</p>
      {per.length > 1 ? <p>Projects: {per.map((p) => p.value).join(", ")}.</p> : null}
    </div>
  </details>;
}

export function KpiGrid({ children }) {
  return <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">{children}</div>;
}

// value: 0..100 or null ("Not assessed"). label is shown on the left, the percentage on the right.
export function PercentBar({ label, value, tone = "info", detail, emptyText = "Not assessed" }) {
  const v = value === null || value === undefined || !Number.isFinite(Number(value)) ? null : Math.max(0, Math.min(100, Number(value)));
  return <div className="space-y-1" data-percent={v ?? "none"}>
    <div className="flex justify-between gap-3 text-sm"><span className="truncate">{label}</span><span className="tabular-nums text-[var(--text-secondary)] shrink-0">{v === null ? emptyText : `${Math.round(v * 10) / 10}%`}</span></div>
    <div className="bar" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={v ?? undefined}><div className={`bar-fill fill-${tone}`} style={{ width: `${v ?? 0}%` }} /></div>
    {detail ? <p className="text-xs text-[var(--text-tertiary)]">{detail}</p> : null}
  </div>;
}

// Severity counts as one stacked strip plus badges. counts: { CRITICAL, HIGH, ... }.
export function SeverityStrip({ counts = {}, empty = "No open findings" }) {
  const rows = SEVERITIES.map((s) => [s, Number(counts[s] || 0)]).filter(([, n]) => n > 0);
  const total = rows.reduce((n, [, v]) => n + v, 0);
  if (!total) return <p className="text-sm text-[var(--text-secondary)]">{empty}</p>;
  return <div className="space-y-2">
    <div className="sev-strip" aria-hidden>{rows.map(([s, n]) => <span key={s} className={`seg seg-${s.toLowerCase()}`} style={{ width: `${(n / total) * 100}%` }} />)}</div>
    <div className="flex flex-wrap gap-1.5">{rows.map(([s, n]) => <SeverityBadge key={s} severity={s} count={n} />)}</div>
  </div>;
}

// "info" is the informational Threat model stage: it never passes or blocks the run, so it shows an info icon, not an empty circle.
const STAGE_ICON = { ok: CheckCircle2, bad: XCircle, warn: AlertTriangle, run: Loader2, muted: Circle, info: Info };
// stages: [{ name, tone, status, duration, findings, detail, to }]
export function StageTimeline({ stages, label = "Pipeline stages" }) {
  return <ol className="timeline" aria-label={label}>
    {stages.map((s, i) => {
      const Icon = STAGE_ICON[s.tone] || Circle;
      const inner = <>
        <div className="flex items-center gap-2"><Icon size={16} className={`tone-${s.tone} ${s.tone === "run" ? "animate-spin" : ""}`} aria-hidden /><span className="font-semibold">{s.name}</span></div>
        <StatusPill tone={s.tone}>{s.status}</StatusPill>
        <dl className="stage-meta">
          <div><dt>Duration</dt><dd>{s.duration || "—"}</dd></div>
          <div><dt>Findings</dt><dd>{s.findings ?? "—"}</dd></div>
        </dl>
        {s.detail ? <div className="text-xs text-[var(--text-secondary)] break-words">{s.detail}</div> : null}
      </>;
      return <li key={s.name} className={`stage stage-${s.tone}`} data-stage={s.name} data-status={s.status}>
        {s.to ? <Link to={s.to} className="block space-y-2" aria-label={`${s.name} results`}>{inner}</Link> : <div className="space-y-2">{inner}</div>}
        {i < stages.length - 1 ? <ChevronRight className="stage-arrow" size={18} aria-hidden /> : null}
      </li>;
    })}
  </ol>;
}

export function ProjectSelector({ selection, allowAll = false, label = "Project" }) {
  const { projects, projectId, setProjectId, loading } = selection;
  return <label className="project-select">
    <span className="sr-only">{label}</span>
    <select aria-label={label} className="input min-w-[12rem]" value={projectId} disabled={loading && !projects.length} onChange={(e) => setProjectId(e.target.value)}>
      {allowAll ? <option value="">All my projects</option> : null}
      {!allowAll && !projects.length ? <option value="">{loading ? "Loading projects…" : "No projects"}</option> : null}
      {projects.map((p) => <option key={p.id} value={p.id}>{p.name}{p.role === "member" ? " (shared, read-only)" : ""}</option>)}
    </select>
  </label>;
}

export function PageHeader({ title, subtitle, actions, selector }) {
  return <header className="page-header">
    <div className="min-w-0"><h1 className="page-title">{title}</h1>{subtitle ? <p className="text-sm text-[var(--text-secondary)] mt-1">{subtitle}</p> : null}</div>
    <div className="flex flex-wrap items-center gap-2">{selector}{actions}</div>
  </header>;
}

export function Loading({ label = "Loading…", rows = 3 }) {
  return <div role="status" aria-live="polite" className="card p-5 space-y-3">
    <p className="text-sm text-[var(--text-secondary)] flex items-center gap-2"><Loader2 size={14} className="animate-spin" aria-hidden />{label}</p>
    {Array.from({ length: rows }).map((_, i) => <div key={i} className="h-6 skeleton" />)}
  </div>;
}

export function ErrorState({ message, onRetry }) {
  return <div role="alert" className="card p-5 border-[color-mix(in_srgb,var(--accent-red)_45%,transparent)] flex flex-wrap items-center justify-between gap-3">
    <p className="text-sm flex items-center gap-2"><XCircle size={16} className="tone-bad" aria-hidden />{message}</p>
    {onRetry ? <button className="secondary-btn inline-flex items-center gap-1.5" onClick={onRetry}><RefreshCw size={14} aria-hidden />Retry</button> : null}
  </div>;
}

export function Empty({ title, message, action }) {
  return <div className="card p-8 text-center flex flex-col items-center gap-2" data-empty>
    <Inbox size={28} className="text-[var(--text-tertiary)]" aria-hidden />
    <h3 className="font-semibold">{title}</h3>
    {message ? <p className="text-sm text-[var(--text-secondary)] max-w-xl">{message}</p> : null}
    {action || null}
  </div>;
}

// The one gate every page uses: loading, then error (with retry), then "no projects", then the content.
export function SelectionGate({ selection, children, needProject = true }) {
  if (selection.loading && !selection.projects.length) return <Loading label="Loading your projects…" />;
  if (selection.error) return <ErrorState message={selection.error} onRetry={selection.reload} />;
  if (!selection.projects.length) return <Empty title="No projects yet" message="Add a GitHub repository on the Projects page to start scanning it." action={<Link className="primary-btn" to="/projects">Add a project</Link>} />;
  if (needProject && !selection.projectId) return <Empty title="Select a project" message="Choose one of your projects above." />;
  return children;
}

export function Table({ columns, rows, empty = "Nothing to show.", rowKey = (r, i) => r.id ?? i, label }) {
  // An API answer without its list (e.g. members: undefined) shows the empty state instead of crashing the page.
  const list = Array.isArray(rows) ? rows : [];
  return <div className="table-wrap"><table className="data-table" aria-label={label}>
    <thead><tr>{columns.map((c) => <th key={c.key} className={c.className}>{c.label}</th>)}</tr></thead>
    <tbody>{list.length ? list.map((r, i) => <tr key={rowKey(r, i)}>{columns.map((c) => <td key={c.key} className={c.className}>{c.render ? c.render(r) : r[c.key] ?? "—"}</td>)}</tr>)
      : <tr><td colSpan={columns.length} className="empty-cell">{empty}</td></tr>}</tbody>
  </table></div>;
}

export const when = (v) => (v ? new Date(v).toLocaleString() : "—");
export function duration(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(Number(ms)) || Number(ms) < 0) return null;
  const s = Math.round(Number(ms) / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), r = s % 60;
  if (m < 60) return `${m}m ${r}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}
export function ago(v, now = Date.now()) {
  const t = Date.parse(v);
  if (!Number.isFinite(t)) return "—";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
// "SOME_CODE_VALUE" -> "Some code value" (backend codes shown as plain language).
export function plain(code) {
  const s = String(code || "").replace(/_/g, " ").trim().toLowerCase();
  return s ? s[0].toUpperCase() + s.slice(1) : "";
}
export const errorText = (e, fallback) => e?.response?.data?.error || fallback;

// One failing panel shows an error card instead of blanking the whole page.
export class PanelBoundary extends Component {
  constructor(props) { super(props); this.state = { failed: false }; }
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch() { /* nothing is sent anywhere; the card below is the report */ }
  render() {
    if (this.state.failed) return <div role="alert" className="card p-4 text-sm">{this.props.label || "This panel"} could not be displayed with the data the server returned. Reload the page; if it persists, the panel's API answer is incomplete.</div>;
    return this.props.children;
  }
}
