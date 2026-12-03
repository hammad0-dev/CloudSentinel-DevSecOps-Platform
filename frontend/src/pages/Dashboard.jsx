// Dashboard (SRS FR-12): security score, open findings by severity, per-project status, latest runs and the
// deployment status with its live URL. Every number comes from the API:
//   GET /governance/summary?status=OPEN[&project=]   score + open findings by severity / source
//   GET /projects/:id/pipelines                         latest runs per project
//   GET /auto-deploy/:id/status                         deployment + live URL (404 = auto deploy off)
//   GET /threat-model/summary[?project=]                 latest threat model per project (Module 3 FE-7)
// Results are one click away: each project row links to its SAST / Dependency / IaC / DAST results.
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, AlertOctagon, ExternalLink, GitBranch, ShieldAlert, ShieldCheck } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, ProjectSelector, ScoreInfo, SelectionGate, SeverityBadge, SeverityStrip, StatusPill, Table, ago, errorText } from "../components/ui";
import { boardRows, runStatus, scoreTone, severityCounts } from "../utils/views";

const SOURCE = { ACTIVE_DAST: "Active DAST", DEPENDENCY: "Dependencies", IAC: "IaC", IMAGE: "Container image" };

export function LiveUrl({ view }) {
  if (view.liveUrl) return <a className="text-[var(--accent-blue)] inline-flex items-center gap-1 break-all" href={view.liveUrl} target="_blank" rel="noreferrer">{view.liveUrl}<ExternalLink size={12} aria-hidden /></a>;
  if (view.liveText) return <span className="text-[var(--text-secondary)]">{view.liveText}</span>;
  return <span className="text-[var(--text-tertiary)]">—</span>;
}

const resultLinks = (id) => [["SAST", `/projects/${id}/sast`], ["Deps", `/results/dependencies?project=${id}`], ["IaC", `/results/iac?project=${id}`], ["DAST", `/projects/${id}/dast`]];

// Threat model card (FE-7): modeled threats by severity and how many no pipeline stage covers.
export function ThreatModelCard({ data, error, scoped }) {
  const to = scoped ? `/threat-model?project=${scoped}` : "/threat-model";
  // An answer without the expected lists is shown as "not reported" instead of breaking the dashboard.
  if (data && (!Array.isArray(data.projects) || typeof data.totals !== "object" || !data.totals)) data = null;
  const t = data?.totals;
  const by = (k, v) => Number(t?.[k]?.[v] || 0);
  return <Card title={<span className="inline-flex items-center gap-2"><ShieldAlert size={16} className="text-[var(--text-tertiary)]" aria-hidden />Threat model</span>}
    subtitle={data ? `${data.projects.length} project${data.projects.length === 1 ? "" : "s"} modeled · STRIDE threats from the latest model` : "STRIDE threats from the latest model"}
    actions={<Link className="text-sm text-[var(--accent-blue)]" to={to}>Open threat model</Link>}>
    <div data-testid="threat-model-card">
      {error ? <p className="text-sm text-[var(--text-secondary)]">{error}</p>
        : !data ? <p className="text-sm text-[var(--text-secondary)]">Not reported.</p>
        : !data.projects.length ? <p className="text-sm text-[var(--text-secondary)]">No threat model yet. It runs as the first stage of the next pipeline run, or open the page and run it now.</p>
        : <div className="space-y-3">
          <SeverityStrip counts={t.bySeverity || {}} empty="No threats in the latest model." />
          <dl className="grid grid-cols-3 gap-2 text-sm">
            <div><dt className="text-xs text-[var(--text-tertiary)]">Threats</dt><dd className="tabular-nums font-semibold">{Number(t.total || 0)}</dd></div>
            <div><dt className="text-xs text-[var(--text-tertiary)]">Confirmed by a scan</dt><dd className={`tabular-nums font-semibold ${by("byStatus", "CONFIRMED") ? "tone-bad" : ""}`}>{by("byStatus", "CONFIRMED")}</dd></div>
            <div><dt className="text-xs text-[var(--text-tertiary)]">Not covered</dt><dd className={`tabular-nums font-semibold ${by("byStatus", "NOT_COVERED") ? "tone-warn" : ""}`} data-testid="not-covered">{by("byStatus", "NOT_COVERED")}</dd></div>
          </dl>
        </div>}
    </div>
  </Card>;
}

export function DashboardView({ summary, rows, runs, scoped, threats, threatsError }) {
  const sev = severityCounts(summary?.bySeverity);
  const score = summary?.score?.value ?? null;
  const open = summary ? Number(summary.total || 0) : null;
  const deployed = rows.filter((r) => r.deploy.status === "ACTIVE").length;
  const failing = rows.filter((r) => ["bad", "warn"].includes(runStatus(r.pipelines?.[0]?.status).tone)).length;
  const q = scoped ? `&project=${scoped}` : "";
  return <div className="space-y-4">
    <KpiGrid>
      <Kpi label="Security score" icon={ShieldCheck} value={score === null ? null : `${score}/100`} tone={scoreTone(score)} hint={summary?.score ? <ScoreInfo score={summary.score} /> : null} />
      <Kpi label="Open findings" icon={AlertOctagon} value={open} to={`/findings?status=OPEN${q}`} />
      <Kpi label="Critical" value={summary ? sev.CRITICAL : null} tone={sev.CRITICAL ? "critical" : undefined} to={`/findings?status=OPEN&severity=CRITICAL${q}`} />
      <Kpi label="High" value={summary ? sev.HIGH : null} tone={sev.HIGH ? "high" : undefined} to={`/findings?status=OPEN&severity=HIGH${q}`} />
      <Kpi label="Runs needing attention" icon={GitBranch} value={rows.length ? failing : null} tone={failing ? "warn" : undefined} hint="Latest run failed or needs a fix" to="/cicd" />
      <Kpi label="Deployed on EKS" icon={Activity} value={rows.length ? deployed : null} to="/cloud" />
    </KpiGrid>
    <div className="grid xl:grid-cols-3 gap-4">
      <Card title="Open findings by severity" subtitle="SAST, dependencies, IaC, container image and DAST">
        {summary ? <SeverityStrip counts={sev} empty="No open findings recorded. Missing scans do not establish security." /> : <p className="text-sm text-[var(--text-secondary)]">Not reported.</p>}
        {summary?.bySource?.some((s) => s.value > 0) ? <ul className="mt-4 space-y-1 text-sm">{summary.bySource.filter((s) => s.value > 0).map((s) => <li key={s.name} className="flex justify-between"><span>{SOURCE[s.name] || s.name}</span><span className="tabular-nums">{s.value}</span></li>)}</ul> : null}
      </Card>
      <Card title="Latest runs" subtitle="Newest pipeline executions" className="xl:col-span-2" actions={<Link className="text-sm text-[var(--accent-blue)]" to="/cicd">All runs</Link>}>
        <Table label="Latest runs" rowKey={(r) => r.run.id} rows={runs} empty="No pipeline runs yet. Push to a connected repository to start one."
          columns={[
            { key: "project", label: "Project", render: (r) => r.project.name },
            { key: "run", label: "Run", render: (r) => <Link className="text-[var(--accent-blue)]" to={`/projects/${r.project.id}/executions/${r.run.id}/report`}>#{r.run.id}</Link> },
            { key: "status", label: "Status", render: (r) => { const s = runStatus(r.run.status); return <StatusPill tone={s.tone}>{s.label}</StatusPill>; } },
            { key: "trigger", label: "Trigger", render: (r) => r.run.triggered_by || "—" },
            { key: "when", label: "Started", render: (r) => <span title={new Date(r.run.started_at).toLocaleString()}>{ago(r.run.started_at)}</span> },
          ]} />
      </Card>
    </div>
    <ThreatModelCard data={threats} error={threatsError} scoped={scoped} />
    <Card title="Projects" subtitle="Latest run, deployment and live URL per project">
      <Table label="Project status" rowKey={(r) => r.project.id} rows={rows} empty="No projects in this selection."
        columns={[
          { key: "name", label: "Project", render: (r) => <Link className="font-medium hover:underline" to={`/projects/${r.project.id}`}>{r.project.name}</Link> },
          { key: "run", label: "Latest run", render: (r) => { if (r.pipelinesError) return <span className="text-[var(--text-tertiary)]">Unavailable</span>; const p = r.pipelines?.[0]; const s = runStatus(p?.status); return <span className="inline-flex items-center gap-2"><StatusPill tone={s.tone}>{s.label}</StatusPill>{p ? <span className="text-xs text-[var(--text-tertiary)]">{ago(p.started_at)}</span> : null}</span>; } },
          { key: "open", label: "Open findings", render: (r) => (r.openFindings ? <span className="flex flex-wrap gap-1">{r.openFindings.total ? ["CRITICAL", "HIGH", "MEDIUM", "LOW"].filter((k) => r.openFindings[k]).map((k) => <SeverityBadge key={k} severity={k} count={r.openFindings[k]} />) : <span className="text-xs text-[var(--text-tertiary)]">None open</span>}</span> : <span className="text-xs text-[var(--text-tertiary)]">Not reported</span>) },
          { key: "deploy", label: "Deployment", render: (r) => <StatusPill tone={r.deploy.tone}>{r.deploy.label}</StatusPill> },
          { key: "url", label: "Live URL", render: (r) => <LiveUrl view={r.deploy} /> },
          { key: "results", label: "Results", render: (r) => <span className="flex flex-wrap gap-2 text-xs">{resultLinks(r.project.id).map(([l, to]) => <Link key={l} className="text-[var(--accent-blue)] hover:underline" to={to}>{l}</Link>)}</span> },
        ]} />
    </Card>
  </div>;
}

export default function Dashboard() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ allowAll: true, userId: user?.id });
  const { projects, projectId } = selection;
  const [summary, setSummary] = useState(null), [summaryError, setSummaryError] = useState("");
  const [board, setBoard] = useState(null), [boardError, setBoardError] = useState(""), [loading, setLoading] = useState(true), [revision, setRevision] = useState(0);
  const [threats, setThreats] = useState(null), [threatsError, setThreatsError] = useState("");

  // Two requests per page: GET /governance/summary (score, findings) and GET /projects/summary (every project's
  // latest run, open findings and deployment).
  const load = useCallback(async (signal) => {
    setLoading(true); setSummaryError(""); setBoardError("");
    await api.post("/governance/sync", {}, { signal }).catch(() => null); // imports the latest stored scans; the summary still loads without it
    setThreatsError("");
    const [s, b, tm] = await Promise.all([
      api.get("/governance/summary", { params: { status: "OPEN", project: projectId || undefined }, signal }).then((r) => r.data).catch((e) => { if (!signal.aborted) setSummaryError(errorText(e, "Findings summary unavailable.")); return null; }),
      api.get("/projects/summary", { signal }).then((r) => r.data).catch((e) => { if (!signal.aborted) setBoardError(errorText(e, "Project status unavailable.")); return null; }),
      api.get("/threat-model/summary", { params: { project: projectId || undefined }, signal }).then((r) => r.data).catch((e) => { if (!signal.aborted) setThreatsError(errorText(e, "Threat model summary unavailable.")); return null; }),
    ]);
    if (signal.aborted) return;
    setSummary(s); setBoard(b); setThreats(tm); setLoading(false);
  }, [projectId]);

  useEffect(() => {
    if (selection.loading || !projects.length) return undefined;
    const c = new AbortController();
    load(c.signal);
    return () => c.abort();
  }, [load, selection.loading, projects.length, revision]);

  const { rows, runs } = boardRows(board, projectId);
  return <div className="space-y-4">
    <PageHeader title="Security overview" subtitle={projectId ? `Project: ${selection.project?.name || ""}` : `Your ${projects.length} project${projects.length === 1 ? "" : "s"}`}
      selector={<ProjectSelector selection={selection} allowAll />}
      actions={<><Link className="secondary-btn" to="/findings">All findings</Link><button className="secondary-btn" disabled={loading} onClick={() => setRevision((n) => n + 1)}>Refresh</button></>} />
    <SelectionGate selection={selection} needProject={false}>
      {summaryError ? <ErrorState message={summaryError} onRetry={() => setRevision((n) => n + 1)} /> : null}
      {boardError ? <ErrorState message={boardError} onRetry={() => setRevision((n) => n + 1)} /> : null}
      {loading && !board && !summary ? <Loading label="Loading security status…" rows={4} /> : rows.length || summary ? <DashboardView summary={summary} rows={rows} runs={runs} scoped={projectId} threats={threats} threatsError={threatsError} /> : <Empty title="Nothing to show" />}
    </SelectionGate>
  </div>;
}
