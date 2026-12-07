// Compliance (SRS FR-18.1-18.6): score, controls passed / failed, open findings, OWASP Top 10 and CIS mapping,
// per-category percentage bars and export. All values from GET /governance/summary (compliance section) after
// POST /governance/sync; the PDF from GET /governance/export/compliance. No frontend scoring: the pass rate and
// coverage are the backend's; category bars show each category's share of the mapped findings.
import { useEffect, useState } from "react";
import { Download, FileJson } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, ErrorState, Kpi, KpiGrid, Loading, PageHeader, PercentBar, ProjectSelector, ScoreInfo, SelectionGate, Table } from "../components/ui";
import { owaspCardText } from "../utils/owaspSummary";

const sources = ["SAST", "DEPENDENCY", "IAC", "IMAGE", "DAST", "ACTIVE_DAST"];
const sourceName = { DEPENDENCY: "Dependencies", IAC: "IaC", IMAGE: "Image", ACTIVE_DAST: "Active DAST" };
const percentage = (value) => (value == null ? "Not assessed" : `${value}%`);
function saveBlob(blob, name) { const url = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = url; link.download = name; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }

export function FrameworkCard({ title, value, description, note }) {
  return <section className="card p-4 space-y-2 min-w-0"><h2 className="card-title">{title}</h2><p className="text-sm text-[var(--text-secondary)]">{description}</p>
    <div className="bar"><div className="bar-fill fill-info" style={{ width: `${value ?? 0}%` }} /></div>
    <div className="flex justify-between gap-2 text-sm"><span>{percentage(value)}</span><span className="text-[var(--text-secondary)] text-right">{note}</span></div></section>;
}

function Controls({ title, rows, framework }) {
  return <Card title={title}><Table label={title} rows={rows} rowKey={(r) => r.id} empty={`No ${title.includes("OWASP") ? "OWASP" : "CIS"}-mapped findings`} columns={[
    { key: "id", label: "Control ID" }, { key: "framework", label: "Framework", render: () => framework }, { key: "name", label: "Description" },
    { key: "findings", label: "Findings" }, { key: "critical", label: "Critical", render: (r) => r.bySeverity?.CRITICAL || 0 }, { key: "high", label: "High", render: (r) => r.bySeverity?.HIGH || 0 },
  ]} /></Card>;
}

// Per-category pass rate = assessed slots passed / assessed slots (project x category, from the backend). A category
// nobody could assess shows why instead of a percentage.
export function CategoryBars({ title, rows, empty }) {
  const list = (rows || []).filter((r) => r && (r.assessed !== undefined || r.passRate !== undefined));
  return <Card title={title} subtitle="Pass rate = assessed controls passed / assessed controls">
    {list.length ? <div className="space-y-3">{list.map((r) => <PercentBar key={r.id} label={`${r.id} ${r.name || ""}`} value={r.passRate ?? null} emptyText="No assessed controls"
      tone={r.passRate === null || r.passRate === undefined ? "info" : r.passRate >= 80 ? "ok" : r.passRate >= 50 ? "warn" : "bad"}
      detail={r.assessed ? `${r.passed} passed, ${r.failed} failed of ${r.assessed} assessed${r.notAssessed ? ` · ${r.notAssessed} unassessed` : ""}` : `Unassessed: ${r.notAssessedReason || "no recorded check"}`} />)}</div>
      : <p className="text-sm text-[var(--text-secondary)]">{empty}</p>}
  </Card>;
}

export default function ComplianceDashboard() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ allowAll: true, userId: user?.id });
  const project = selection.projectId;
  const [version, setVersion] = useState("2021");
  const [data, setData] = useState(null), [error, setError] = useState(""), [loading, setLoading] = useState(true), [exporting, setExporting] = useState(false), [revision, setRevision] = useState(0);
  const query = new URLSearchParams({ ...(project ? { project } : {}), owaspVersion: version }).toString();
  const ready = !selection.loading && selection.projects.length > 0;
  useEffect(() => {
    if (!ready) return undefined;
    const controller = new AbortController(); let active = true;
    async function load() {
      setLoading(true); setError("");
      try {
        await api.post("/governance/sync", {}, { signal: controller.signal });
        const s = await api.get(`/governance/summary?${query}`, { signal: controller.signal });
        if (active) setData(s.data);
      } catch (e) { if (active && !controller.signal.aborted) { setError(e.response?.data?.error || "Unable to load pipeline compliance results"); setData(null); } }
      finally { if (active) setLoading(false); }
    }
    load(); const timer = setInterval(load, 30000);
    return () => { active = false; controller.abort(); clearInterval(timer); };
  }, [query, revision, ready]);
  async function report() { setExporting(true); try { const r = await api.get(`/governance/export/compliance?${query}`, { responseType: "blob" }); saveBlob(r.data, "cloudsentinel-compliance.pdf"); } catch { setError("Unable to export report. Please retry."); } finally { setExporting(false); } }

  const compliance = data?.compliance, metrics = compliance?.metrics || {}, overall = compliance?.overall || {};
  const mappedOwasp = compliance?.owasp.filter((c) => c.findings > 0) || [], mappedCis = compliance?.cisControls?.filter((c) => c.findings > 0) || [];
  const openFindings = data ? (data.byStatus || []).find((s) => s.name === "OPEN")?.value ?? 0 : null;
  return <div className="space-y-4 min-w-0">
    <PageHeader title="Compliance Dashboard" subtitle="OWASP Top 10 and CIS mapping from the combined pipeline results" selector={<ProjectSelector selection={selection} allowAll />}
      actions={<>
        <button className="primary-btn flex items-center gap-2" disabled={!data || exporting || loading} onClick={report}><Download size={16} aria-hidden />{exporting ? "Exporting…" : "Export Readable Report"}</button>
        <button className="secondary-btn flex items-center gap-2" disabled={!data || loading} onClick={() => saveBlob(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }), "cloudsentinel-compliance.json")}><FileJson size={16} aria-hidden />Export JSON</button>
      </>} />
    <SelectionGate selection={selection} needProject={false}>
      {error ? <ErrorState message={error} onRetry={() => setRevision((r) => r + 1)} /> : null}
      {loading && !data ? <Loading label="Loading pipeline compliance results…" /> : null}
      {data && compliance ? <>
        <div className="grid lg:grid-cols-[18rem_minmax(0,1fr)] gap-4">
          <section className="card p-5 text-center space-y-2 flex flex-col justify-center" aria-label="Compliance score">
            <p className="kpi-label">Controls pass rate</p>
            <p className={`text-5xl font-bold ${overall.passRate == null ? "text-[var(--text-tertiary)]" : overall.passRate >= 80 ? "tone-ok" : overall.passRate >= 50 ? "tone-warn" : "tone-bad"}`}>{percentage(overall.passRate ?? null)}</p>
            <p className="text-xs text-[var(--text-secondary)]">Docker assessment pass rate · Failed controls: {overall.FAIL || 0} · Unmapped findings: {compliance.unmapped}</p>
          </section>
          <div className="space-y-3">
            <KpiGrid>
              <Kpi label="Security score" value={data.score?.value == null ? null : <><span>{data.score.value}</span><span className="text-xs font-medium text-[var(--text-tertiary)] ml-0.5">/100</span></>} tone={data.score?.value == null ? undefined : data.score.value >= 80 ? "ok" : data.score.value >= 60 ? "warn" : "bad"} hint={<ScoreInfo score={data.score} />} />
              <Kpi label="Controls passed" value={overall.PASS || 0} tone="ok" />
              <Kpi label="Controls failed" value={overall.FAIL || 0} tone={overall.FAIL ? "bad" : undefined} />
              <Kpi label="Without assessment" value={overall.NOT_ASSESSED || 0} />
              <Kpi label="Open findings" value={openFindings} tone={openFindings ? "warn" : undefined} />
              <Kpi label="OWASP categories hit" value={mappedOwasp.length} hint={`of ${compliance.owasp.length}`} />
            </KpiGrid>
            <p className="text-xs text-[var(--text-secondary)]">Sources: {sources.map((source) => `${sourceName[source] || source} ${data.bySource.find((s) => s.name === source)?.value || 0}`).join(" · ")}</p>
            <p className="text-xs text-[var(--text-secondary)]">Assessed controls: {overall.assessed || 0}/{overall.applicable || 0} · Coverage: {percentage(overall.coverage)} · Errors: {overall.ERROR || 0}</p>
          </div>
        </div>
        <div className="grid md:grid-cols-2 gap-4">
          <FrameworkCard title={compliance.version || "OWASP Top 10"} value={compliance.matching?.owasp?.percentage ?? 0} description={owaspCardText(compliance).description} note={owaspCardText(compliance).note} />
          <FrameworkCard title="CIS Controls" value={compliance.matching?.cisControls?.percentage ?? 0} description={`${compliance.matching?.cisControls?.matched || 0}/18 controls matched · Docker ${metrics.assessed || 0}/${metrics.applicable || 0} assessed project-control slots · ${metrics.PASS || 0} passed · ${metrics.FAIL || 0} failed`} note={`Control matching · Docker pass rate: ${percentage(metrics.passRate)}`} />
        </div>
        <div className="grid lg:grid-cols-2 gap-4">
          <CategoryBars title={`${compliance.version || "OWASP Top 10"} by category`} rows={compliance.owasp} empty="No OWASP categories are registered." />
          <CategoryBars title={`${compliance.benchmarks?.[0]?.name || "CIS Docker Benchmark"} by control`} rows={compliance.cis || []} empty="No CIS controls are registered." />
        </div>
        <Controls title="Mapped OWASP Controls" rows={mappedOwasp} framework={compliance.version} />
        <Controls title="Mapped CIS Controls" rows={mappedCis} framework="CIS Controls v8 (associations)" />
        <details className="card p-4"><summary className="cursor-pointer font-semibold">Pipeline evidence and assessment details</summary>
          <p className="text-sm my-3">Results refresh every 30 seconds. Includes stored results from all scanning stages; deployment does not itself assess compliance. Missing scans and zero findings do not establish compliance.</p>
          <label className="block mb-3 text-sm">OWASP version<select aria-label="OWASP version" className="input ml-2" value={version} onChange={(e) => setVersion(e.target.value)}>{(compliance.availableOwaspVersions || ["2021"]).map((v) => <option key={v}>{v}</option>)}</select></label>
          <Table label="Stored scans" rows={data.recentScans} columns={[{ key: "project_name", label: "Project" }, { key: "source", label: "Source", render: (s) => sourceName[s.source] || s.source }, { key: "scan_id", label: "Scan", render: (s) => `#${s.scan_id}` }, { key: "source_status", label: "Result" }, { key: "evidence", label: "Evidence", render: (s) => (s.details_complete ? "Complete" : "Incomplete") }]} />
          <p className="text-sm mt-3">CIS assessment pass rate: {percentage(metrics.passRate)} ({metrics.PASS || 0} passed / {metrics.assessed || 0} assessed). {metrics.assessed ? "" : "No verified CIS checks are available yet: they need Dockerfile targets with explicit check outcomes."}</p>
          <p className="text-sm mt-3">{metrics.methodology}</p><p className="text-sm mt-2">{compliance.limitations}</p>
          <div className="mt-3"><Table label="Project controls" rows={compliance.projectControls || []} rowKey={(c) => `${c.project_id}-${c.id}`} columns={[{ key: "project_name", label: "Project" }, { key: "id", label: "Control" }, { key: "name", label: "Description" }, { key: "status", label: "Assessment" }]} /></div>
        </details>
      </> : null}
    </SelectionGate>
  </div>;
}
