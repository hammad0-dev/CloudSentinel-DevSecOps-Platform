// CI/CD: the latest run as a timeline SAST -> Dependency -> IaC -> DAST -> Promote with status, duration and
// finding counts per stage (GET /reports/projects/:id/executions/:executionId), the NEEDS FIX panel (file, line,
// error, fix hint), the live URL card with the deployment steps (GET /auto-deploy/:id/status) and the run history (GET /projects/:id/pipelines).
// The Minikube test deploy is not a stage: DAST needs it, so it is shown inside the DAST card.
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ExternalLink, FileWarning, Globe } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Loading, PageHeader, ProjectSelector, SelectionGate, StageTimeline, StatusPill, Table, ago, duration, errorText, when } from "../components/ui";
import { fileSourcesView, needsFixView, promoteStageView, testEnvironmentView, visibleCompletedStages } from "../utils/pipelineStages";
import { deploymentView, runStatus, stageRows } from "../utils/views";
import StagingAccess from "../components/StagingAccess";
import DeployProgress from "../components/DeployProgress";

export const FLOW = "Threat model → SAST → Dependency → IaC → DAST → Promote";

// NEEDS FIX panel: file, line, exact error and how to fix it; "fix the file and push again".
export function NeedsFixPanel({ view }) {
  if (!view) return null;
  return <div role="alert" className="rounded-lg border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_10%,transparent)] p-4 text-sm">
    <div className="font-bold text-[var(--warn)] mb-2 flex items-center gap-2"><FileWarning size={16} aria-hidden />NEEDS FIX: a file in your repository must be fixed</div>
    {view.problems.length ? <ul className="space-y-2">{view.problems.map((p, i) => <li key={i} className="rounded-md bg-black/20 p-2">
      <div><span className="font-mono text-[var(--warn)]">{p.location}</span>: <span className="text-[var(--bad-text)]">{p.error}</span></div>
      {p.hint && <div className="text-[var(--text-secondary)] mt-1">How to fix: {p.hint}</div>}
    </li>)}</ul> : <p className="text-[var(--bad-text)]">{view.summary}</p>}
    <p className="mt-2 font-semibold">{view.instruction}</p>
  </div>;
}

// Which files the run used (the repository's own or generated).
export function FileSources({ rows }) {
  if (!rows.length) return null;
  return <div className="flex flex-wrap gap-2 text-xs">{rows.map((r) => <span key={r.file} className={`px-2 py-0.5 rounded border ${r.source === "generated" ? "bg-[var(--accent-soft)] border-[color-mix(in_srgb,var(--accent)_40%,transparent)] text-[var(--accent)]" : r.source === "existing" ? "bg-transparent border-[var(--border)] text-[var(--text-secondary)]" : "bg-[var(--bg-tertiary)] border-[var(--border-subtle)] text-[var(--text-tertiary)]"}`}>{r.file}: {r.source === "existing" ? "existing (your file)" : r.source}</span>)}</div>;
}

// The timeline rows of one run: report stages + the DAST test environment + Promote, linked to their results.
export function timelineStages({ pipeline, report, deployment, projectId }) {
  const promote = promoteStageView(pipeline?.promote_result);
  const testEnv = testEnvironmentView(pipeline, deployment);
  const needsFix = needsFixView(pipeline);
  const q = `?projectId=${projectId}&executionId=${pipeline?.id}`;
  const links = { "Threat model": `/threat-model?project=${projectId}`, SAST: `/projects/${projectId}/sast${q}`, Dependency: `/dependencies${q}`, IaC: `/iac${q}`, DAST: `/projects/${projectId}/dast${q}` };
  return stageRows(report, { pipeline, promote }).map((s) => {
    const row = { ...s, duration: duration(s.durationMs), to: report && links[s.name] ? links[s.name] : undefined };
    if (s.findings !== null && s.findings !== undefined) row.findings = s.critical ? `${s.findings} (${s.critical} critical)` : String(s.findings);
    if (s.name === "Threat model" && s.findings !== null && s.findings !== undefined) row.findings = `${s.findings} threat${s.findings === 1 ? "" : "s"}${s.critical ? ` (${s.critical} critical)` : ""}`;
    if (s.name === "DAST") {
      if (needsFix && s.status === "Not run") Object.assign(row, { status: "Needs fix", tone: "warn" });
      row.detail = <span className="space-y-0.5 block"><span className="block">{testEnv.label}</span>{testEnv.stagingUrl ? <span className="block break-all">Staging URL: {testEnv.stagingUrl}</span> : null}</span>;
    }
    return row;
  });
}

export function LiveUrlCard({ status }) {
  const v = deploymentView(status);
  return <Card title="Live URL" subtitle="EKS deployment from Promote">
    <div className="flex flex-wrap items-center gap-2 mb-2"><Globe size={16} className="text-[var(--text-tertiary)]" aria-hidden /><StatusPill tone={v.tone}>{v.label}</StatusPill>
      {v.health ? <StatusPill tone={v.health.status === "healthy" ? "ok" : v.health.status === "pending" ? "muted" : "warn"}>Health: {v.health.status}</StatusPill> : null}</div>
    {v.liveUrl ? <a className="text-[var(--accent-blue)] inline-flex items-center gap-1 break-all" href={v.liveUrl} target="_blank" rel="noreferrer">{v.liveUrl}<ExternalLink size={12} aria-hidden /></a>
      : <p className="text-sm text-[var(--text-secondary)]">{v.liveText || (status?.hidden ? "Automatic EKS deployment is off on this server." : status ? "No live deployment for this project." : "Deployment status unavailable.")}</p>}
    {v.health?.checkedAt ? <p className="text-xs text-[var(--text-tertiary)] mt-1">Health checked {ago(v.health.checkedAt)}</p> : null}
    {status && !status.hidden ? <div className="mt-3"><DeployProgress status={status} /></div> : null}
    <Link to="/cloud" className="text-xs text-[var(--accent-blue)] mt-2 inline-block">Open Cloud page</Link>
  </Card>;
}

export default function CICDPipeline() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const { projectId } = selection;
  const [pipelines, setPipelines] = useState([]), [deployments, setDeployments] = useState([]), [report, setReport] = useState(null);
  const [deploy, setDeploy] = useState(null), [loading, setLoading] = useState(false), [error, setError] = useState(""), [revision, setRevision] = useState(0);

  const load = useCallback(async (signal, quiet) => {
    if (!projectId) return;
    if (!quiet) setLoading(true);
    try {
      const [pipeRes, depRes, auto] = await Promise.all([
        api.get(`/projects/${projectId}/pipelines`, { signal }),
        api.get(`/deployment/${projectId}/history`, { signal }).catch(() => ({ data: { deployments: [] } })),
        api.get(`/auto-deploy/${projectId}/status`, { signal }).then((r) => r.data).catch((e) => (e.response?.status === 404 ? { hidden: true } : null)),
      ]);
      const list = pipeRes.data.pipelines || [];
      setPipelines(list); setDeployments(depRes.data.deployments || []); setDeploy(auto); setError("");
      if (list[0]) setReport(await api.get(`/reports/projects/${projectId}/executions/${list[0].id}`, { signal }).then((r) => r.data).catch(() => null));
      else setReport(null);
    } catch (e) {
      if (!signal.aborted) setError(errorText(e, "Failed to load pipeline data"));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [projectId]);

  const running = ["RUNNING", "TRIGGERED"].includes(pipelines[0]?.status);
  useEffect(() => {
    setPipelines([]); setReport(null); setDeploy(null);
    const c = new AbortController();
    load(c.signal, false);
    return () => c.abort();
  }, [load, revision]);
  useEffect(() => {
    const c = new AbortController();
    const t = setInterval(() => load(c.signal, true), running ? 5000 : 20000);
    return () => { clearInterval(t); c.abort(); };
  }, [load, running]);

  const latest = pipelines[0];
  const deployInfo = latest ? deployments.find((d) => d.pipeline_execution_id === latest.id) || deployments[0] : null;
  const runState = runStatus(latest?.status);
  return <div className="space-y-4">
    <PageHeader title="CI/CD pipeline" subtitle={`Automated pipeline: ${FLOW}`} selector={<ProjectSelector selection={selection} />}
      actions={<button className="secondary-btn" disabled={loading || !projectId} onClick={() => setRevision((n) => n + 1)}>Refresh</button>} />
    <SelectionGate selection={selection}>
      {error ? <ErrorState message={error} onRetry={() => setRevision((n) => n + 1)} /> : null}
      {loading && !pipelines.length ? <Loading label="Loading pipeline runs…" /> : !latest ? (!error && <Empty title="No pipeline runs yet" message="Push to the connected GitHub repository to trigger the first run." />) : <>
        <div className="grid xl:grid-cols-[minmax(0,1fr)_20rem] gap-4">
          <Card title={<span className="inline-flex items-center gap-2">Run #{latest.id} <StatusPill tone={runState.tone}>{runState.label}</StatusPill></span>}
            subtitle={`${latest.triggered_by || "trigger not recorded"} · started ${when(latest.started_at)}${latest.completed_at ? ` · finished ${when(latest.completed_at)}` : ""}`}
            actions={<Link className="secondary-btn text-xs" to={`/projects/${projectId}/executions/${latest.id}/report`}>Full report</Link>}>
            <div className="space-y-4">
              <StageTimeline stages={timelineStages({ pipeline: latest, report, deployment: deployInfo, projectId })} />
              {!report ? <p className="text-xs text-[var(--text-tertiary)]">Stage durations and finding counts are unavailable: the execution report could not be loaded.</p> : null}
              <NeedsFixPanel view={needsFixView(latest)} />
              {latest.failure_reason && latest.status !== "NEEDS_FIX" ? <p role="alert" className="text-sm text-[var(--bad-text)]">{latest.failure_reason}</p> : null}
              <FileSources rows={fileSourcesView(latest, deployInfo)} />
              {deployInfo?.staging_url && deployInfo.status === "SUCCESS" ? <StagingAccess projectId={projectId} appName={deployInfo.app_name} stagingUrl={deployInfo.staging_url} /> : null}
            </div>
          </Card>
          <LiveUrlCard status={deploy} />
        </div>
        <Card title="Run history" subtitle="Last 20 executions">
          <Table label="Run history" rows={pipelines} columns={[
            { key: "id", label: "Run", render: (p) => <span className="mono">#{p.id}</span> },
            { key: "status", label: "Status", render: (p) => { const s = runStatus(p.status); return <div className="space-y-1"><StatusPill tone={s.tone}>{s.label}</StatusPill>{p.failure_reason ? <p className={`text-xs max-w-md ${p.status === "NEEDS_FIX" ? "text-[var(--warn)]" : "text-[var(--bad-text)]"}`}>{p.failure_reason}</p> : null}</div>; } },
            { key: "stages", label: "Stages passed", render: (p) => { const done = visibleCompletedStages(p.stages_completed); return done.length ? <span className="flex flex-wrap gap-1">{done.map((s) => <span key={s} className="pill pill-muted">{s}</span>)}</span> : "—"; } },
            { key: "trigger", label: "Trigger", render: (p) => p.triggered_by || "—" },
            { key: "started", label: "Started", render: (p) => when(p.started_at) },
            { key: "duration", label: "Duration", render: (p) => duration(p.completed_at ? Date.parse(p.completed_at) - Date.parse(p.started_at) : null) || "—" },
            { key: "report", label: "", render: (p) => <Link className="text-[var(--accent-blue)] text-xs" to={`/projects/${projectId}/executions/${p.id}/report`}>Report</Link> },
          ]} />
        </Card>
      </>}
    </SelectionGate>
  </div>;
}
