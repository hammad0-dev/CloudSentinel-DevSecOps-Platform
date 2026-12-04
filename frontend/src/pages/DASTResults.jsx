import { executionResultsApi } from "../utils/executionScan";
import { useSearchParams } from "react-router-dom";
import { Fragment, useEffect, useState } from "react";
import toast from "react-hot-toast";
import { useParams } from "react-router-dom";
import { ShieldAlert, ScanSearch, TriangleAlert, Link2, Save } from "lucide-react";
import PageHeader from "../components/PageHeader";
import { Kpi, KpiGrid, StatusPill } from "../components/ui";
import SeverityBadge from "../components/SeverityBadge";
import liveApi from "../lib/api";
import HistoricalDastDiagnostics from "../components/HistoricalDastDiagnostics";
import { dastEngineLabel } from "../utils/scanEngine";

const SEV_COLORS = {
  HIGH:          "border-[color-mix(in_srgb,var(--sev-high)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-high)_8%,transparent)]",
  MEDIUM:        "border-[color-mix(in_srgb,var(--sev-medium)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-medium)_8%,transparent)]",
  LOW:           "border-[color-mix(in_srgb,var(--sev-low)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-low)_8%,transparent)]",
  INFORMATIONAL: "border-[color-mix(in_srgb,var(--sev-info)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-info)_8%,transparent)]",
};

// ml-dast rule findings carry their kind in attack_type / response_details: the CSRF check is a
// heuristic (LOW, medium confidence), stored XSS and the other rules are deterministic, not ML.
export function findingKind(f) {
  const t = String(f?.attack_type || "");
  if (t === "csrf_heuristic") return "heuristic · medium confidence";
  if (t === "stored_xss") return "stored · rule-based";
  if (t.startsWith("passive_")) return "passive check";
  if (String(f?.response_details || "").startsWith("[rule-based")) return "rule-based";
  return "";
}

export default function DASTResults({ projectId } = {}) {
  const params = useParams();
  const id = projectId || params.id;                        // project id from URL
  const [searchParams] = useSearchParams();
  const executionId = searchParams.get("executionId");
  const reportProjectId = searchParams.get("projectId");
  const api = executionResultsApi(liveApi, reportProjectId || id, executionId);

  const [data, setData]           = useState(null);
  const [loading, setLoading]     = useState(true);
  const [scanning, setScanning]   = useState(false);
  const [expanded, setExpanded]   = useState(null);
  const [severityTab, setSeverityTab] = useState("ALL");
  const [search, setSearch]       = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [savingUrl, setSavingUrl] = useState(false);
  const [fetchError, setFetchError] = useState(null);

  const load = async () => {
    if (!id) return;
    setLoading(true);
    setFetchError(null);
    try {
      const r = await api.get("/dast/" + id);
      setData(r.data);
      if (r.data.target_url) setTargetUrl(r.data.target_url);
    } catch (err) {
      const msg = err.response?.data?.error || err.message || "Unknown error";
      console.error("[DASTResults] load failed:", err);
      setFetchError(msg);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, [id, executionId]);

  // Poll while scan is RUNNING
  useEffect(() => {
    const st = String(data?.latestScan?.status || "").toUpperCase();
    if (!id || st !== "RUNNING") return undefined;
    const t = setInterval(() => {
      api.get("/dast/" + id).then((r) => { setData(r.data); }).catch(() => {});
    }, 5000);
    return () => clearInterval(t);
  }, [id, data?.latestScan?.status]);

  const saveTargetUrl = async () => {
    if (!id || !targetUrl.trim()) return;
    setSavingUrl(true);
    try {
      await api.patch("/dast/target/" + id, { target_url: targetUrl.trim() });
      await load();
    } catch (err) {
      setFetchError(null); toast.error(err.response?.data?.error || "Failed to save target URL");
    } finally {
      setSavingUrl(false);
    }
  };

  const runScan = async () => {
    if (!id) return;
    setScanning(true);
    try {
      await api.post("/dast/scan/" + id, null, { timeout: 1_800_000 });
      await load();
    } catch (err) {
      toast.error(err.response?.data?.error || "DAST scan failed");
      await load();
    } finally {
      setScanning(false);
    }
  };

  const summary     = data?.summary   || {};
  const allFindings = data?.findings  || [];
  const latestScan  = data?.latestScan || null;
  const scanStatus  = String(latestScan?.status || "").toUpperCase();

  const filtered = allFindings.filter((f) => {
    const matchSev    = severityTab === "ALL" || (f.severity || "").toUpperCase() === severityTab;
    const matchSearch = search === "" ||
      [f.alert, f.endpoint, f.param, f.attack_type].join(" ").toLowerCase().includes(search.toLowerCase());
    return matchSev && matchSearch;
  });

  if (fetchError) {
    return (
      <div className="space-y-6">
        <PageHeader title="DAST Scan Results" subtitle="Dynamic Application Security Testing — ML engine" />
        <div className="card p-6 border border-[color-mix(in_srgb,var(--bad)_40%,transparent)] text-[var(--bad-text)]">
          <p className="font-semibold mb-1">Failed to load DAST results</p>
          <p className="text-sm">{fetchError}</p>
          <button className="mt-3 secondary-btn text-xs" onClick={load}>Retry</button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="DAST results"
        subtitle={`Dynamic testing of the running test environment · ${dastEngineLabel(latestScan)}`}
        actions={
          <button
            className="primary-btn inline-flex items-center gap-2"
            onClick={runScan}
            disabled={Boolean(executionId) || scanning || scanStatus === "RUNNING" || !data?.target_url}
            title={!data?.target_url ? "Set a target URL below first" : ""}
          >
            <ScanSearch size={14} />
            {scanning || scanStatus === "RUNNING" ? "Scanning…" : "Run DAST Scan"}
          </button>
        }
      />

      <HistoricalDastDiagnostics projectId={id} />

      {/* Target URL configuration */}
      <div className="card p-4">
        <p className="text-xs text-[var(--text-tertiary)] uppercase tracking-wide mb-2 flex items-center gap-1">
          <Link2 size={11} /> DAST Target URL
        </p>
        <div className="flex items-center gap-2">
          <input
            className="input flex-1"
            placeholder="e.g. http://localhost:3001  (the running app the DAST scan will probe)"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
          />
          <button
            className="secondary-btn inline-flex items-center gap-1"
            onClick={saveTargetUrl}
            disabled={Boolean(executionId) || savingUrl || !targetUrl.trim()}
          >
            <Save size={13} />
            {savingUrl ? "Saving…" : "Save"}
          </button>
        </div>
        {!data?.target_url && (
          <p className="text-xs text-[var(--warn)] mt-1">No target URL saved yet: save one before scanning.</p>
        )}
        {data?.target_url && (
          <p className="text-xs text-[var(--ok)] mt-1">Target: <span className="font-mono">{data.target_url}</span></p>
        )}
      </div>

      {/* Scan status banners */}
      {scanStatus === "RUNNING" && (
        <div className="card p-3 border border-[var(--border-strong)] text-[var(--text-secondary)] text-sm flex items-center gap-2">
          <StatusPill tone="run">Running</StatusPill> {dastEngineLabel(latestScan)} scan is running against <span className="font-mono ml-1">{latestScan?.target_url}</span> ; results appear automatically.
        </div>
      )}
      {scanStatus === "FAILED" && (
        <div className="card p-3 border border-[color-mix(in_srgb,var(--bad)_40%,transparent)] text-[var(--bad-text)] text-sm flex items-center gap-2">
          <TriangleAlert size={14} /> Last scan failed{latestScan?.failure_reason ? `: ${latestScan.failure_reason}` : "."} Make sure the target URL is reachable and the DAST engine service is running.
        </div>
      )}

      <KpiGrid>
        <Kpi label="Findings" icon={ShieldAlert} value={loading || !latestScan ? null : summary.total ?? allFindings.length} hint={latestScan ? null : "No scan yet"} />
        <Kpi label="High" value={loading || !latestScan ? null : summary.high ?? 0} tone={summary.high ? "high" : undefined} />
        <Kpi label="Medium" value={loading || !latestScan ? null : summary.medium ?? 0} tone={summary.medium ? "medium" : undefined} />
        <Kpi label="Low" value={loading || !latestScan ? null : summary.low ?? 0} />
        <Kpi label="Informational" value={loading || !latestScan ? null : summary.informational ?? 0} />
        <Kpi label="Engine" value={dastEngineLabel(latestScan)} hint={latestScan ? latestScan.status : null} />
      </KpiGrid>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        {["ALL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"].map((s) => (
          <button
            key={s}
            onClick={() => setSeverityTab(s)}
            className={`px-3 py-1.5 rounded-lg text-sm border ${severityTab === s ? "bg-[var(--accent-blue)] border-[var(--accent-blue)] text-[var(--accent-text-on)]" : "border-[var(--border-subtle)]"}`}
          >
            {s}
          </button>
        ))}
        <input
          className="input w-full md:w-72 ml-auto"
          placeholder="Search findings, URLs, params…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      {/* Findings table */}
      <div className="card overflow-x-auto">
        <table className="data-table">
          <thead className="text-left text-[var(--text-tertiary)] border-b border-[var(--border-subtle)]">
            <tr>
              <th className="p-3">Risk</th>
              <th>Alert</th>
              <th>Endpoint (URL)</th>
              <th>Method</th>
              <th>Param</th>
              <th>CWE</th>
              <th>▼</th>
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr><td colSpan={7} className="p-6 text-center text-[var(--text-tertiary)]">Loading…</td></tr>
            )}
            {!loading && filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="p-6 text-center text-[var(--text-tertiary)]">
                  {allFindings.length === 0
                    ? (latestScan ? "No DAST findings in the latest scan." : "No scan run yet. Save a target URL above then click Run DAST Scan.")
                    : "No findings match the current filter."}
                </td>
              </tr>
            )}
            {!loading && filtered.map((f, i) => (
              <Fragment key={f.id ?? i}>
                <tr key={f.id} className="border-b border-[var(--border-subtle)] hover:bg-[var(--bg-hover)]">
                  <td className="p-3"><SeverityBadge severity={f.severity} /></td>
                  <td className="max-w-[200px] truncate font-medium" title={f.alert}>
                    {f.alert}
                    {findingKind(f) && (
                      <span data-testid="dast-kind" className="ml-2 text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded border border-[var(--border-subtle)] text-[var(--text-secondary)]">
                        {findingKind(f)}
                      </span>
                    )}
                  </td>
                  <td className="font-mono text-xs text-[var(--accent-blue)] max-w-[220px] truncate" title={f.endpoint}>
                    {f.endpoint || "—"}
                  </td>
                  <td className="text-[var(--text-secondary)]">{f.method || "—"}</td>
                  <td className="font-mono text-xs text-[var(--text-secondary)] max-w-[100px] truncate" title={f.param}>{f.param || "—"}</td>
                  <td className="text-xs text-[var(--text-tertiary)]">{f.cwe_id ? "CWE-" + f.cwe_id : "—"}</td>
                  <td>
                    <button
                      onClick={() => setExpanded(expanded === i ? null : i)}
                      className="text-[var(--text-tertiary)] hover:text-white px-2"
                    >
                      {expanded === i ? "▲" : "▼"}
                    </button>
                  </td>
                </tr>
                {expanded === i && (
                  <tr key={f.id + "-detail"} className="border-b border-[var(--border-subtle)]">
                    <td colSpan={7} className="p-4 bg-[var(--bg-canvas)] space-y-3">
                      {/* Attack payload */}
                      {f.request_payload && (
                        <div>
                          <p className="text-xs text-[var(--sev-high-text)] uppercase tracking-wide mb-1">Attack Payload</p>
                          <pre className="bg-[var(--bg-tertiary)] border border-[color-mix(in_srgb,var(--sev-high)_28%,transparent)] rounded p-2 text-xs font-mono overflow-auto whitespace-pre-wrap break-all text-[var(--sev-high-text)]">{f.request_payload}</pre>
                        </div>
                      )}
                      {/* Response evidence */}
                      {f.response_details && (
                        <div>
                          <p className="text-xs text-[var(--text-tertiary)] uppercase tracking-wide mb-1">Response Evidence</p>
                          <pre className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2 text-xs font-mono overflow-auto whitespace-pre-wrap break-all text-[var(--text-primary)]">{f.response_details}</pre>
                        </div>
                      )}
                      {/* Remediation */}
                      {f.solution && (
                        <div className="bg-[var(--bg-canvas)] border border-[color-mix(in_srgb,var(--ok)_30%,transparent)] rounded p-3">
                          <p className="text-xs text-[var(--ok)] uppercase tracking-wide mb-1 flex items-center gap-1">
                            <ShieldAlert size={11} /> Remediation / Solution
                          </p>
                          <p className="text-sm text-[var(--ok)]">{f.solution}</p>
                        </div>
                      )}
                      {/* Metadata row */}
                      <div className="grid md:grid-cols-4 gap-3 text-xs">
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">Full Endpoint</p>
                          <p className="font-mono text-[var(--text-primary)] break-all">{f.endpoint || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">HTTP Method</p>
                          <p className="font-mono text-[var(--text-primary)]">{f.method || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">Parameter</p>
                          <p className="font-mono text-[var(--text-primary)] break-all">{f.param || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">CWE</p>
                          {f.cwe_id ? (
                            <a href={"https://cwe.mitre.org/data/definitions/" + f.cwe_id + ".html"} target="_blank" rel="noreferrer" className="font-mono text-[var(--accent-blue)] hover:text-[var(--text-primary)] underline">
                              CWE-{f.cwe_id} ↗
                            </a>
                          ) : <p className="font-mono text-[var(--text-tertiary)]">—</p>}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>

      {/* Scan metadata footer */}
      {latestScan && (
        <p className="text-xs text-[var(--text-tertiary)] text-right">
          Last scan: {new Date(latestScan.completed_at || latestScan.started_at).toLocaleString()} ·
          Target: <span className="font-mono">{latestScan.target_url}</span> ·
          Engine: {dastEngineLabel(latestScan)} ·
          Status: <span className={scanStatus === "COMPLETED" ? "text-[var(--ok)]" : scanStatus === "FAILED" ? "text-[var(--bad-text)]" : "text-[var(--warn)]"}>{latestScan.status}</span>
        </p>
      )}
    </div>
  );
}
