// Execution report: one pipeline run's saved evidence (GET /reports/projects/:id/executions/:executionId) as a stage
// timeline (status and duration, Promote included), gates, NEEDS FIX, findings per scanner and the DAST test
// environment; live Kyverno compliance of the namespace is labelled as live. JSON / HTML / print exports.
import { getExecutionResultsLink } from "../utils/executionScan";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Download, ExternalLink, FileCode2, Printer } from "lucide-react";
import StagingAccess from "../components/StagingAccess";
import api from "../lib/api";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, SeverityBadge, StageTimeline, StatusPill, Table } from "../components/ui";
import { buildPrintableExecutionReport, downloadReport, formatDuration, getCleanPackagesText, getDetailedFindingCount, getDetailedFindingGroups, getFindingDetails, getFindingIdentifier, getFindingLocation, getKubernetesSummary, getSastStatusText, getSastSummaryCount, getStageRows, getFileSources, getNeedsFix, shortCommit } from "../utils/executionReport";
import { runStatus } from "../utils/views";
import { FileSources, NeedsFixPanel } from "./CICDPipeline";

const display = (v) => (v === null || v === undefined || v === "" ? "—" : String(v));
const safeUrl = (v) => { try { const u = new URL(v); return ["http:", "https:"].includes(u.protocol) ? u.href : null; } catch { return null; } };
const RESULT = { PASSED: ["Passed", "ok"], BLOCKED: ["Blocked", "bad"], FAILED: ["Failed", "bad"], RUNNING: ["Running", "run"], NOT_RUN: ["Not run", "muted"], NEEDS_FIX: ["Needs fix", "warn"], SKIPPED: ["Skipped", "muted"], COMPLETED: ["Completed", "info"] };
const SCAN_KEYS = ["sast", "dependency", "iac", "image", "dast"];

// Report stages -> timeline rows (Container image and Active DAST included, as recorded).
export function reportTimeline(report) {
  return getStageRows(report).map((s) => {
    const [status, tone] = RESULT[s.result] || [String(s.result || "Unknown"), "muted"];
    if (s.stage === "Threat model") return { name: s.stage, status, tone, duration: s.durationMs === null || s.durationMs === undefined ? null : s.duration, findings: s.result === "COMPLETED" ? `${s.threats} threats` : null, detail: s.reason || null };
    return { name: s.stage, status, tone, duration: s.durationMs === null || s.durationMs === undefined ? null : s.duration, findings: null, detail: [s.testEnvironment, s.engine !== "—" ? s.engine : null].filter(Boolean).join(" · ") || null };
  });
}

function Findings({ name, items, resultsLink, scan, footnote }) {
  return <Card title={`${name} (${items.length})`} actions={resultsLink ? <Link to={resultsLink} className="text-sm text-[var(--accent-blue)] inline-flex items-center gap-1">View results<ExternalLink size={13} aria-hidden /></Link> : null}>
    {!items.length ? <p className="text-sm text-[var(--text-secondary)]">{scan?.status === "COMPLETED" ? "No findings." : scan ? `Scan status: ${scan.status}. No linked findings available.` : "This stage has no scan linked to this run."}</p>
      : <Table label={`${name} findings`} rows={items} rowKey={(f, i) => `${getFindingIdentifier(f)}-${i}`} columns={[
        { key: "severity", label: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
        { key: "id", label: "Rule / CVE", render: (f) => <span className="mono text-xs">{display(getFindingIdentifier(f))}</span> },
        { key: "loc", label: "Package, path or endpoint", render: (f) => <span className="break-all">{display(getFindingLocation(f))}</span> },
        { key: "details", label: "Details", render: (f) => <span className="text-[var(--text-secondary)]">{getFindingDetails(f) || "No advisory text in the scanner output"}</span> },
      ]} />}
    {footnote ? <p className="text-xs text-[var(--text-tertiary)] mt-2">{footnote}</p> : null}
  </Card>;
}

export default function ExecutionReport() {
  const { projectId, executionId } = useParams();
  const [report, setReport] = useState(null), [live, setLive] = useState(null), [loading, setLoading] = useState(true), [error, setError] = useState(null), [rev, setRev] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true); setError(null); setLive(null);
    api.get(`/reports/projects/${projectId}/executions/${executionId}`)
      .then((r) => active && setReport(r.data))
      .catch((e) => { if (active) { const s = e.response?.status; setError(s === 404 ? "This run is not available for the selected project." : e.response?.data?.error || "Unable to load the execution report."); } })
      .finally(() => active && setLoading(false));
    api.get(`/kubernetes/projects/${projectId}/policies`)
      .then((r) => active && setLive({ status: r.data?.status, reason: r.data?.reason, compliance: r.data?.compliance || null }))
      .catch(() => active && setLive({ status: "unavailable", reason: "Kubernetes policy reports could not be read" }));
    return () => { active = false; };
  }, [projectId, executionId, rev]);
  const merged = useMemo(() => (report ? { ...report, kubernetes: { ...(report.kubernetes || {}), live } } : null), [report, live]);
  const groups = useMemo(() => getDetailedFindingGroups(merged), [merged]);

  const header = (title, subtitle, actions) => <PageHeader title={title} subtitle={subtitle} actions={<><Link className="secondary-btn" to={`/cicd?project=${projectId}`}>Pipeline history</Link>{actions}</>} />;
  if (loading && !report) return <div className="space-y-4">{header(`Run #${executionId}`, "Execution report")}<Loading label="Loading execution report…" /></div>;
  if (error) return <div className="space-y-4">{header(`Run #${executionId}`, "Execution report")}<ErrorState message={error} onRetry={() => setRev((n) => n + 1)} /></div>;
  if (!merged) return <Empty title="No report data" />;

  const { execution, deployment, scans = {}, counts = {}, gates = {}, source = {}, timing = {}, gateRules = {} } = merged;
  const meta = merged.report || {};
  const staging = safeUrl(deployment?.staging_url);
  const gatesList = [["Static security", gates.staticPassed], ["Image security", gates.imagePassed], ["DAST test environment", gates.deploymentSucceeded], ["DAST", gates.dastCompleted], ["DAST security", gates.dastPassed]];
  const needsFix = getNeedsFix(merged);
  const run = runStatus(execution.status);
  const json = () => downloadReport(JSON.stringify(merged, null, 2), "application/json", `cloudsentinel-execution-${executionId}.json`);
  const html = () => downloadReport(buildPrintableExecutionReport(merged), "text/html", `cloudsentinel-execution-${executionId}.html`);
  return <div className="space-y-4">
    {header(`Run #${execution.id}`, `${execution.name || "Project"} · execution report`, <>
      <button className="secondary-btn inline-flex items-center gap-1" onClick={json}><FileCode2 size={14} aria-hidden />JSON</button>
      <button className="secondary-btn inline-flex items-center gap-1" onClick={html}><Download size={14} aria-hidden />HTML</button>
      <button className="primary-btn inline-flex items-center gap-1" onClick={() => window.print()}><Printer size={14} aria-hidden />Print</button></>)}
    <KpiGrid>
      <Kpi label="Status" value={<StatusPill tone={run.tone}>{run.label}</StatusPill>} hint={execution.triggered_by || null} />
      <Kpi label="Duration" value={execution.completed_at ? formatDuration(timing.durationMs) : "In progress"} hint={execution.started_at ? `Started ${new Date(execution.started_at).toLocaleString()}` : null} />
      <Kpi label="Detailed findings" value={getDetailedFindingCount(merged)} hint={`SAST summary: ${getSastSummaryCount(merged)}`} />
      <Kpi label="Critical" value={Number(counts.bySeverity?.CRITICAL || 0)} tone={counts.bySeverity?.CRITICAL ? "critical" : undefined} />
      <Kpi label="High" value={Number(counts.bySeverity?.HIGH || 0)} tone={counts.bySeverity?.HIGH ? "high" : undefined} />
      <Kpi label="Commit" value={source.commit ? <span className="mono text-base" title={source.commit}>{shortCommit(source.commit)}</span> : null} hint={source.branch || source.note || null} />
    </KpiGrid>
    <Card title="Pipeline stages" subtitle="Status and duration as recorded for this run">
      <StageTimeline stages={reportTimeline(merged)} label="Run stages" />
      {execution.failure_reason && execution.status !== "NEEDS_FIX" ? <p role="alert" className="text-sm text-[var(--bad-text)] mt-3">{execution.failure_reason}</p> : null}
      <div className="mt-3"><FileSources rows={getFileSources(merged)} /></div>
    </Card>
    {needsFix.length ? <NeedsFixPanel view={{ problems: needsFix, summary: execution.failure_reason || "", instruction: "Fix the file and push again. The next push runs the pipeline again and continues to DAST and Promote when your files are valid." }} /> : null}
    <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-3">{gatesList.map(([name, passed]) => <Kpi key={name} label={`${name} gate`} value={<StatusPill tone={passed === true ? "ok" : passed === false ? "bad" : "muted"}>{passed === true ? "Passed" : passed === false ? "Not passed" : "Not evaluated"}</StatusPill>} />)}</div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Card title="Source">
        <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-y-1.5 text-sm">
          <dt className="text-[var(--text-tertiary)]">Repository</dt><dd className="break-all">{source.repository ? <a className="text-[var(--accent-blue)]" href={safeUrl(source.repository) || undefined} target="_blank" rel="noreferrer">{source.repository}</a> : "—"}</dd>
          <dt className="text-[var(--text-tertiary)]">Branch</dt><dd>{display(source.branch)}</dd>
          <dt className="text-[var(--text-tertiary)]">Commit message</dt><dd>{display(source.message)}</dd>
          <dt className="text-[var(--text-tertiary)]">Report ID</dt><dd className="mono break-all">{display(meta.id)}</dd>
          <dt className="text-[var(--text-tertiary)]">Generated</dt><dd>{meta.generatedAt ? new Date(meta.generatedAt).toLocaleString() : "—"}</dd>
        </dl>
      </Card>
      <Card title="DAST test environment and image">
        <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-y-1.5 text-sm">
          <dt className="text-[var(--text-tertiary)]">Environment</dt><dd>{display(deployment?.status)}</dd>
          <dt className="text-[var(--text-tertiary)]">Image</dt><dd className="mono text-xs break-all">{display(deployment?.image_tag || scans.image?.image_tag)}</dd>
          <dt className="text-[var(--text-tertiary)]">DAST mode</dt><dd>{scans.dast?.scan_mode || "Not recorded"}</dd>
        </dl>
        {staging ? <div className="mt-3"><StagingAccess compact projectId={execution.project_id || projectId} appName={deployment?.app_name} stagingUrl={staging} /></div> : null}
      </Card>
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Card title="Kubernetes and compliance"><ul className="space-y-1.5 text-sm">{getKubernetesSummary(merged).map((l) => <li key={l}>{l}</li>)}</ul></Card>
      <Card title="SAST details"><p className="text-sm text-[var(--text-secondary)]">{getSastStatusText(merged)}</p></Card>
    </div>
    <Card title="Gate rules in force" subtitle={gateRules.note}>
      <Table label="Gate rules" rows={gateRules.rules || []} rowKey={(r) => r.stage} columns={[{ key: "stage", label: "Stage" }, { key: "blocks", label: "Blocks", render: (r) => <span className={r.valid === false ? "tone-bad" : ""}>{r.blocks}</span> }, { key: "why", label: "Why", render: (r) => <span className="text-[var(--text-secondary)]">{r.why}</span> }]} />
    </Card>
    <h2 className="card-title pt-2">Findings linked to this run</h2>
    {groups.map(([name, items], index) => <Findings key={name} name={name} items={items} scan={scans[SCAN_KEYS[index]]} resultsLink={getExecutionResultsLink(name, projectId, executionId)} footnote={name === "Dependency / SBOM" ? getCleanPackagesText(merged) : ""} />)}
  </div>;
}
