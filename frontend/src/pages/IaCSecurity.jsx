import toast from "react-hot-toast";
import { executionResultsApi } from "../utils/executionScan";
import { useSearchParams } from "react-router-dom";
import { useEffect, useState } from "react";
import { ShieldAlert, TriangleAlert, FileCode2, ScanSearch } from "lucide-react";
import PageHeader from "../components/PageHeader";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Kpi, KpiGrid, ProjectSelector, SelectionGate, StatusPill } from "../components/ui";
import SeverityBadge from "../components/SeverityBadge";
import liveApi from "../lib/api";

const SEV_ORDER = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, UNKNOWN: 5 };

const SEV_COLORS = {
  CRITICAL: "border-[color-mix(in_srgb,var(--sev-critical)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-critical)_8%,transparent)]",
  HIGH:     "border-[color-mix(in_srgb,var(--sev-high)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-high)_8%,transparent)]",
  MEDIUM:   "border-[color-mix(in_srgb,var(--sev-medium)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-medium)_8%,transparent)]",
  LOW:      "border-[color-mix(in_srgb,var(--sev-low)_40%,transparent)] bg-[color-mix(in_srgb,var(--sev-low)_8%,transparent)]",
};

export default function IaCSecurity() {
  const [searchParams] = useSearchParams();
  const executionId = searchParams.get("executionId");
  const reportProjectId = searchParams.get("projectId");
  const api = executionResultsApi(liveApi, reportProjectId, executionId);

  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id, syncUrl: !executionId });
  const projects = selection.projects;
  const selected = executionId ? String(reportProjectId || "") : selection.projectId;
  const setSelected = selection.setProjectId;
  const [data, setData]           = useState(null);
  const [loading, setLoading]     = useState(false);
  const [scanning, setScanning]   = useState(false);
  const [expanded, setExpanded]   = useState(null);
  const [severityTab, setSeverityTab] = useState("ALL");
  const [search, setSearch]       = useState("");


  // Load findings when project changes
  useEffect(() => {
    if (!selected) return;
    setLoading(true);
    setData(null);
    api.get(`/iac/${selected}`)
      .then((r) => setData(r.data))
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, [selected, executionId]);

  // Poll while scan is RUNNING
  useEffect(() => {
    const st = String(data?.latestScan?.status || "").toUpperCase();
    if (!selected || st !== "RUNNING") return undefined;
    const t = setInterval(() => {
      api.get(`/iac/${selected}`)
        .then((r) => setData(r.data))
        .catch(() => {});
    }, 4000);
    return () => clearInterval(t);
  }, [selected, data?.latestScan?.status]);

  const runScan = async () => {
    if (!selected) return;
    setScanning(true);
    try {
      await api.post(`/iac/scan/${selected}`, null, { timeout: 3_600_000 });
      const r = await api.get(`/iac/${selected}`);
      setData(r.data);
    } catch (error) {
      toast.error(error.response?.data?.error || "IaC scan failed");
      try {
        const r = await api.get(`/iac/${selected}`);
        setData(r.data);
      } catch { /* noop */ }
    } finally {
      setScanning(false);
    }
  };

  const summary   = data?.summary   || {};
  const allFindings = data?.findings || [];
  const latestScan  = data?.latestScan || null;
  const scanStatus  = String(latestScan?.status || "").toUpperCase();

  const filtered = allFindings.filter((f) => {
    const matchSev  = severityTab === "ALL" || (f.severity || "").toUpperCase() === severityTab;
    const matchSearch = search === "" ||
      `${f.config_file} ${f.misconfig_type} ${f.description}`.toLowerCase().includes(search.toLowerCase());
    return matchSev && matchSearch;
  });

  const filesScanned = new Set(allFindings.map((f) => f.config_file)).size;

  return (
    <div className="space-y-6">
      <PageHeader
        title="IaC results"
        subtitle="Terraform, Dockerfile and Kubernetes misconfigurations (Trivy)"
        actions={
          <div className="flex items-center gap-3">
            {executionId ? null : <ProjectSelector selection={selection} />}
            <button
              className="primary-btn inline-flex items-center gap-2"
              onClick={runScan}
              disabled={Boolean(executionId) || scanning || scanStatus === "RUNNING"}
            >
              <ScanSearch size={14} />
              {scanning || scanStatus === "RUNNING" ? "Scanning…" : "Run IaC Scan"}
            </button>
          </div>
        }
      />

      {/* Scan status banner */}
      {scanStatus === "RUNNING" && (
        <div className="card p-3 border border-[var(--border-strong)] text-[var(--text-secondary)] text-sm flex items-center gap-2">
          <StatusPill tone="run">Running</StatusPill> IaC scan is running; results appear automatically.
        </div>
      )}
      {scanStatus === "FAILED" && (
        <div className="card p-3 border border-[color-mix(in_srgb,var(--bad)_40%,transparent)] text-[var(--bad-text)] text-sm flex items-center gap-2">
          <TriangleAlert size={14} /> Last scan failed. Check backend logs for details.
        </div>
      )}

      <KpiGrid>
        <Kpi label="Findings" icon={FileCode2} value={loading || !latestScan ? null : summary.total ?? allFindings.length} hint={!latestScan ? "No scan yet" : summary.rawRecords > summary.total ? `${summary.rawRecords} scanner records, ${summary.rawRecords - summary.total} duplicates merged` : null} />
        <Kpi label="Files with findings" value={loading || !latestScan ? null : summary.files ?? filesScanned} />
        <Kpi label="Critical" icon={ShieldAlert} value={loading || !latestScan ? null : summary.critical ?? 0} tone={summary.critical ? "critical" : undefined} />
        <Kpi label="High" value={loading || !latestScan ? null : summary.high ?? 0} tone={summary.high ? "high" : undefined} />
        <Kpi label="Medium" value={loading || !latestScan ? null : summary.medium ?? 0} />
        <Kpi label="Low" value={loading || !latestScan ? null : summary.low ?? 0} />
      </KpiGrid>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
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
          placeholder="Search findings…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      {/* Findings table */}
      <div className="card overflow-x-auto">
        <table className="data-table">
          <thead className="text-left text-[var(--text-tertiary)] border-b border-[var(--border-subtle)]">
            <tr>
              <th className="p-3">Severity</th>
              <th>Config File</th>
              <th>Line</th>
              <th>Misconfiguration</th>
              <th>ID</th>
              <th>▼</th>
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr><td colSpan={6} className="p-6 text-center text-[var(--text-tertiary)]">Loading…</td></tr>
            )}
            {!loading && filtered.length === 0 && (
              <tr>
                <td colSpan={6} className="p-6 text-center text-[var(--text-tertiary)]">
                  {allFindings.length === 0
                    ? (latestScan ? "No IaC misconfigurations found — clean scan! ✅" : "No scan run yet. Click Run IaC Scan to start.")
                    : "No findings match the current filter."}
                </td>
              </tr>
            )}
            {!loading && filtered.map((f, i) => (
              <>
                <tr key={f.id} className="border-b border-[var(--border-subtle)] hover:bg-[var(--bg-hover)]">
                  <td className="p-3"><SeverityBadge severity={f.severity} /></td>
                  <td className="font-mono text-xs text-[var(--accent-blue)] max-w-[180px] truncate" title={f.config_file}>
                    {f.config_file?.split("/").slice(-2).join("/")}
                  </td>
                  <td className="text-[var(--text-secondary)]">{f.start_line ?? "—"}</td>
                  <td className="max-w-[260px] truncate" title={f.misconfig_type}>{f.misconfig_type}</td>
                  <td className="font-mono text-xs text-[var(--text-tertiary)]">{f.misconfig_id || "—"}</td>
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
                  <tr key={`${f.id}-detail`} className="border-b border-[var(--border-subtle)]">
                    <td colSpan={6} className="p-4 bg-[var(--bg-canvas)] space-y-3">
                      <div>
                        <p className="text-xs text-[var(--text-tertiary)] uppercase tracking-wide mb-1">Description</p>
                        <p className="text-sm text-[var(--text-primary)]">{f.description || "No description available."}</p>
                      </div>
                      {f.resolution && (
                        <div className="bg-[color-mix(in_srgb,var(--ok)_8%,transparent)] border border-[color-mix(in_srgb,var(--ok)_35%,transparent)] rounded p-3">
                          <p className="text-xs text-[var(--ok)] uppercase tracking-wide mb-1 flex items-center gap-1">
                            <ShieldAlert size={11} /> Remediation
                          </p>
                          <p className="text-sm text-[var(--ok)]">{f.resolution}</p>
                        </div>
                      )}
                      <div className="grid md:grid-cols-3 gap-3 text-xs">
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">Config File</p>
                          <p className="font-mono text-[var(--text-primary)] break-all">{f.config_file}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">Rule ID</p>
                          <p className="font-mono text-[var(--accent-blue)]">{f.misconfig_id || "—"}</p>
                        </div>
                        <div className="bg-[var(--bg-tertiary)] border border-[var(--border-subtle)] rounded p-2">
                          <p className="text-[var(--text-tertiary)] mb-1">Line</p>
                          <p className="font-mono text-[var(--text-primary)]">{f.start_line ?? "—"}</p>
                        </div>
                      </div>
                      {f.misconfig_id && (
                        <a
                          href={`https://avd.aquasec.com/misconfig/${f.misconfig_id.toLowerCase()}`}
                          target="_blank"
                          rel="noreferrer"
                          className="text-xs text-[var(--accent-blue)] hover:text-[var(--text-primary)] underline"
                        >
                          View Aqua AVD Rule Docs ↗
                        </a>
                      )}
                    </td>
                  </tr>
                )}
              </>
            ))}
          </tbody>
        </table>
      </div>

      {/* Last scan metadata */}
      {latestScan && (
        <p className="text-xs text-[var(--text-tertiary)] text-right">
          Last scan: {new Date(latestScan.completed_at || latestScan.started_at).toLocaleString()} ·
          Status: <span className={scanStatus === "COMPLETED" ? "text-[var(--ok)]" : scanStatus === "FAILED" ? "text-[var(--bad-text)]" : "text-[var(--warn)]"}>{latestScan.status}</span>
        </p>
      )}
    </div>
  );
}
