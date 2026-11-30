import { executionResultsApi } from "../utils/executionScan";
import { useSearchParams } from "react-router-dom";
import { Fragment, useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import toast from "react-hot-toast";
import { Kpi, KpiGrid } from "../components/ui";
import { Download } from "lucide-react";
import PageHeader from "../components/PageHeader";
import SeverityBadge from "../components/SeverityBadge";
import { ruleDocLink, sastEngineLabel } from "../utils/scanEngine";
import liveApi from "../utils/api";



// Local time (the viewer's time zone), or null.
export const localTime = (v) => (v && Number.isFinite(Date.parse(v)) ? new Date(v).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : null);
// Empty table text: a completed scan with nothing found is a clean result, not "no results".
export function sastEmptyText(data, all) {
  if (all) return "No findings match the current filter.";
  const status = String(data?.lastScanStatus || "").toUpperCase();
  if (status === "COMPLETED" || (!status && data?.lastScan)) return "Scan clean, no findings.";
  if (status === "RUNNING") return "Scan running; findings appear when it completes.";
  if (status === "FAILED") return "The last scan failed, so there are no results. Run the scan again.";
  return "Not scanned yet. Run a SAST scan or push to the repository.";
}

export default function SASTResults({ projectId } = {}) {
  const params = useParams();
  const id = projectId || params.id;
  const [searchParams] = useSearchParams();
  const executionId = searchParams.get("executionId");
  const reportProjectId = searchParams.get("projectId");
  const api = executionResultsApi(liveApi, reportProjectId || id, executionId);

  const [loading, setLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [data, setData] = useState({ summary: {}, vulnerabilities: [] });
  const [fetchError, setFetchError] = useState(null);
  const [search, setSearch] = useState("");
  const [severityTab, setSeverityTab] = useState("ALL");
  const [expanded, setExpanded] = useState(null);

  const load = async () => {
    setLoading(true);
    setFetchError(null);
    try {
      const res = await api.get(`/sast/${id}`);
      setData(res.data);
    } catch (err) {
      const status = err.response?.status;
      const serverMsg = err.response?.data?.error || err.response?.data?.message;
      const message = serverMsg || err.message || "Unknown error";
      console.error("[SASTResults] load() failed:", {
        url: `/sast/${id}`,
        status,
        message,
        axiosResponse: err.response,
        fullError: err,
      });
      setFetchError({ error: true, status, message });
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => { load(); }, [id, executionId]);

  const runScan = async () => {
    setScanLoading(true);
    try {
      await api.post(`/sast/scan/${id}`, null, { timeout: 3_600_000 });
      toast.success("SAST scan completed");
      load();
    } catch (error) {
      toast.error(error.response?.data?.error || "Scan failed");
    } finally {
      setScanLoading(false);
    }
  };

  const downloadBlob = (content, mimeType, filename) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const buildHtmlReport = (report) => {
    const findingsRows = (report.topFindings || [])
      .map(
        (x) =>
          `<tr><td>${x.severity || "INFO"}</td><td>${x.rule || "-"}</td><td>${x.message || "-"}</td><td>${x.file_path || "-"}</td><td>${x.line_number ?? "-"}</td></tr>`
      )
      .join("");

    return `<!doctype html><html><head><meta charset="utf-8" /><title>SAST Report</title><style>
      body { font-family: Inter, system-ui, sans-serif; background:#000000; color:#ffffff; margin:24px; }
      h1,h2 { margin:0 0 8px; } .muted { color:#a3a3a3; }
      .card { background:#181818; border:1px solid #272727; border-radius:8px; padding:14px; margin:14px 0; }
      .grid { display:grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap:10px; }
      .kpi { background:#1f1f1f; border:1px solid #313131; border-radius:8px; padding:10px; }
      table { width:100%; border-collapse: collapse; font-size:13px; } th, td { border:1px solid #272727; padding:8px; text-align:left; } th { background:#1f1f1f; }
    </style></head><body>
      <h1>CloudSentinel SAST Report</h1>
      <p class="muted">Generated at: ${new Date(report.generatedAt || Date.now()).toLocaleString()}</p>
      <div class="card"><h2>Project</h2>
        <p><strong>Name:</strong> ${report.project?.name || "-"}</p>
        <p><strong>Repository:</strong> ${report.project?.repo_url || "-"}</p>
        <p><strong>Language:</strong> ${report.project?.language || "Unknown"}</p>
      </div>
      <div class="card"><h2>Totals</h2><div class="grid">
        <div class="kpi"><div class="muted">Issues</div><div>${report.totals?.issues ?? 0}</div></div>
        <div class="kpi"><div class="muted">Critical</div><div>${report.totals?.critical ?? 0}</div></div>
        <div class="kpi"><div class="muted">High</div><div>${report.totals?.high ?? 0}</div></div>
        <div class="kpi"><div class="muted">Medium/Low</div><div>${report.totals?.medium ?? 0}</div></div>
      </div></div>
      <div class="card"><h2>Top Findings</h2>
        <table><thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>File</th><th>Line</th></tr></thead>
        <tbody>${findingsRows || '<tr><td colspan="5">No findings</td></tr>'}</tbody></table>
      </div>
    </body></html>`;
  };

  const exportReport = async () => {
    try {
      const res = await api.get(`/sast/report/${id}`);
      downloadBlob(
        buildHtmlReport(res.data),
        "text/html",
        `cloudsentinel-sast-report-${id}.html`
      );
      toast.success("SAST report exported");
    } catch {
      toast.error("Failed to export report");
    }
  };

  const filtered = useMemo(() => {
    return data.vulnerabilities.filter((v) => {
      const matchSearch = `${v.rule} ${v.message} ${v.file_path}`.toLowerCase().includes(search.toLowerCase());
      const matchSeverity = severityTab === "ALL" ? true : (v.severity || "").toUpperCase() === severityTab;
      return matchSearch && matchSeverity;
    });
  }, [data, search, severityTab]);



  if (fetchError) {
    return (
      <div className="space-y-6">
        <PageHeader title="SAST results" subtitle="Error loading results" />
        <div className="card p-6 border border-[color-mix(in_srgb,var(--bad)_60%,transparent)] bg-[color-mix(in_srgb,var(--bad)_8%,transparent)]">
          <p className="text-[var(--bad-text)] font-semibold text-lg mb-1">Failed to load scan results</p>
          {fetchError.status && (
            <p className="text-[var(--bad-text)] text-sm mb-1">
              HTTP Status: <span className="font-mono">{fetchError.status}</span>
            </p>
          )}
          <p className="text-[var(--bad-text)] text-sm font-mono break-all">{fetchError.message}</p>
          <p className="text-[var(--text-tertiary)] text-xs mt-3">Check the browser DevTools Console and Network tab for the full error details.</p>
          <button className="primary-btn mt-4" onClick={load}>Retry</button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="SAST results"
        subtitle={`Engine: ${sastEngineLabel(data.engine)} · Last scanned: ${localTime(data.lastScan) || "Not scanned"}`}
        actions={
          <div className="flex items-center gap-2">
            <button className="secondary-btn inline-flex items-center gap-2" onClick={exportReport} disabled={Boolean(executionId)}>
              <Download size={14} />
              Export Report
            </button>
            <button className="primary-btn" onClick={runScan} disabled={Boolean(executionId) || scanLoading}>
              {scanLoading ? "Scanning... Please wait" : "Run SAST Scan"}
            </button>
          </div>
        }
      />
      <KpiGrid>
        <Kpi label="Total findings" value={loading ? null : data.summary.total ?? data.vulnerabilities.length} />
        <Kpi label="Critical" value={loading ? null : data.summary.critical || 0} tone={data.summary.critical ? "critical" : undefined} />
        <Kpi label="High" value={loading ? null : data.summary.major || 0} tone={data.summary.major ? "warn" : undefined} />
        <Kpi label="Medium / low" value={loading ? null : data.summary.minor || 0} />
        <Kpi label="Engine" value={sastEngineLabel(data.engine)} />
        <Kpi label="Last scan" value={localTime(data.lastScan) || (data.lastScanStatus === "RUNNING" ? "Running" : "Not scanned")} hint={data.lastScanStatus && data.lastScanStatus !== "COMPLETED" ? `Status: ${data.lastScanStatus}` : null} />
      </KpiGrid>
      <div className="flex flex-wrap items-center gap-2">
        {[["ALL", "All"], ["CRITICAL", "Critical"], ["MAJOR", "High"], ["MINOR", "Medium"], ["INFO", "Info"]].map(([s, label]) => (
          <button key={s} onClick={() => setSeverityTab(s)} className={`px-3 py-1.5 rounded-lg text-sm border ${severityTab === s ? "bg-[var(--accent-blue)] border-[var(--accent-blue)] text-[var(--accent-text-on)]" : "border-[var(--border-subtle)]"}`}>{label}</button>
        ))}
        <input className="input w-full md:w-96 ml-auto" placeholder="Search vulnerabilities..." value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <div className="card overflow-x-auto">
        <table className="data-table">
          <thead className="text-left text-[var(--text-tertiary)] border-b border-[var(--border-subtle)]">
            <tr><th className="p-3">Severity</th><th>Rule ID</th><th>Description</th><th>File</th><th>Line</th><th>Status</th><th>▼</th></tr>
          </thead>
          <tbody>
            {(loading ? [] : filtered).map((v, i) => (
              <Fragment key={`grp-${i}`}>
                <tr className="border-b border-[var(--border-subtle)]">
                  <td className="p-3"><SeverityBadge severity={v.severity} /></td>
                  <td className="font-mono text-xs">{v.rule}</td>
                  <td>{v.message}</td>
                  <td className="text-[var(--accent-blue)]">{v.file_path?.split("/").pop()}</td>
                  <td>{v.line_number || "-"}</td>
                  <td>{v.status || "OPEN"}</td>
                  <td><button onClick={() => setExpanded(expanded === i ? null : i)}>▼</button></td>
                </tr>
                {expanded === i ? (
                  <tr className="border-b border-[var(--border-subtle)]">
                    <td colSpan={7} className="p-4 bg-[var(--bg-canvas)] space-y-3">
                      <div>
                        <p className="text-xs text-[var(--text-tertiary)] uppercase tracking-wide mb-1">Finding Description</p>
                        <p className="text-sm text-[var(--text-primary)]">{v.message}</p>
                      </div>
                      <div className="grid md:grid-cols-3 gap-3 text-xs">
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-3">
                          <p className="text-[var(--text-tertiary)] mb-1">Rule ID</p>
                          <p className="font-mono text-[var(--accent-blue)]">{v.rule || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-3">
                          <p className="text-[var(--text-tertiary)] mb-1">File</p>
                          <p className="font-mono text-[var(--text-primary)] break-all">{v.file_path || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-3">
                          <p className="text-[var(--text-tertiary)] mb-1">Line Number</p>
                          <p className="font-mono text-[var(--text-primary)]">{v.line_number ?? "—"}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-3 text-xs">
                        <span className={`px-2 py-1 rounded font-semibold ${
                          (v.severity || "").toUpperCase() === "CRITICAL" ? "bg-[color-mix(in_srgb,var(--sev-critical)_22%,transparent)] text-[var(--sev-critical-text)]" :
                          (v.severity || "").toUpperCase() === "MAJOR" ? "bg-[color-mix(in_srgb,var(--sev-high)_20%,transparent)] text-[var(--sev-high-text)]" :
                          (v.severity || "").toUpperCase() === "MINOR" ? "bg-[color-mix(in_srgb,var(--sev-medium)_18%,transparent)] text-[var(--sev-medium-text)]" :
                          "bg-[var(--bg-hover)] text-[var(--text-secondary)]"
                        }`}>
                          {v.severity || "INFO"}
                        </span>
                        <span className="text-[var(--text-tertiary)]">Status: <span className="text-[var(--text-primary)]">{v.status || "OPEN"}</span></span>
                        {ruleDocLink(v.rule) && (
                          <a
                            href={ruleDocLink(v.rule).href}
                            target="_blank"
                            rel="noreferrer"
                            className="ml-auto text-[var(--accent-blue)] hover:text-[var(--text-primary)] underline"
                          >
                            {ruleDocLink(v.rule).label}
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            ))}
          </tbody>
        </table>
        {!loading && filtered.length === 0 ? <p className="p-6 text-center text-[var(--text-tertiary)]" data-empty-state>{sastEmptyText(data, data.vulnerabilities.length)}</p> : null}
      </div>
    </div>
  );
}
