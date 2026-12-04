// Monitoring and threat detection (SRS FR-19.1-19.6). Real data only:
//   GET  /monitoring/alerts (+ SSE /monitoring/stream, polling fallback)   live alert list
//   PATCH /monitoring/alerts/:id                                         acknowledge / resolve with a note
//   GET  /monitoring/alerts/:id/context                                  related logs (±5 min) and pipeline run
//   GET  /monitoring/logs (tail-polled every 5 s)                         live log stream
//   GET  /cluster/projects/:id/monitoring                                monitoring status, metrics, events
import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, Pause, Play, Radio, Siren } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, PercentBar, ProjectSelector, SelectionGate, SeverityBadge, StatusPill, Table, ago, errorText, when } from "../components/ui";
import { alertMatches, alertParams, logParams, logSources } from "../utils/monitoringFilters";
import { affectedComponent, mergeLogLines } from "../utils/views";

const SEVERITIES = ["", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
const STATUSES = ["OPEN,ACKNOWLEDGED", "OPEN", "ACKNOWLEDGED", "RESOLVED", ""];
const STATUS_LABEL = { "OPEN,ACKNOWLEDGED": "Active", OPEN: "Open", ACKNOWLEDGED: "Acknowledged", RESOLVED: "Resolved", "": "All" };
const STATUS_TONE = { OPEN: "bad", ACKNOWLEDGED: "warn", RESOLVED: "ok" };
const POLL_MS = 15000, TAIL_MS = 5000;
export const RULE_TITLES = {
  failed_login_burst: "Repeated failed logins",
  webhook_signature_burst: "Webhook invalid-signature burst",
  pipeline_trigger_anomaly: "Unusual pipeline trigger rate",
  k8s_pod_restart_loop: "Pod restart loop",
  kyverno_denied_spike: "Kyverno policy-denied spike",
  secret_expiring: "Secret expiring or expired",
  pipeline_blocked: "Pipeline blocked by a security gate",
  pipeline_needs_fix: "Pipeline waiting for a file fix",
  hardcoded_secret: "Hardcoded secret in code",
  kyverno_admission_denied: "Kyverno blocked a deployment",
  cloudtrail_suspicious_api: "Suspicious AWS API call (CloudTrail)",
};

export function alertSummary(alert) {
  const d = alert.details || {};
  switch (alert.rule) {
    case "failed_login_burst": return `${d.count} failed logins for ${d.account ? `account ${d.account}` : `IP ${d.ip}`}`;
    case "webhook_signature_burst": return `${d.count} invalid webhook signatures${d.repositories?.length ? ` (${d.repositories.join(", ")})` : ""}`;
    case "pipeline_trigger_anomaly": return `${d.count} pipeline runs in 10 min for project ${alert.project_id ?? "?"}`;
    case "k8s_pod_restart_loop": return `${d.namespace}/${d.pod} (${d.container}) restarted ${d.restarts}x${d.reason ? ` — ${d.reason}` : ""}`;
    case "kyverno_denied_spike": return `${d.count} policy violations in ${d.namespace}${d.policies?.length ? ` (${d.policies.join(", ")})` : ""}`;
    default: return d.description || alert.rule;
  }
}

// Reads an SSE stream with fetch so the JWT travels in the Authorization header, not the URL.
// onEvent(name, data) per frame; resolves never (throws when the stream fails or closes).
export async function readSse(path, signal, onOpen, onEvent) {
  const res = await fetch(`${api.defaults.baseURL}${path}`, { headers: { Authorization: `Bearer ${localStorage.getItem("cloudsentinel_token") || ""}` }, signal });
  if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
  onOpen();
  const reader = res.body.getReader(), decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) throw new Error("stream closed");
    buf += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, idx); buf = buf.slice(idx + 2);
      const name = (block.split("\n").find((l) => l.startsWith("event: ")) || "").slice(7);
      const data = block.split("\n").filter((l) => l.startsWith("data: ")).map((l) => l.slice(6)).join("\n");
      if (name && data) { try { onEvent(name, JSON.parse(data)); } catch { /* malformed frame */ } }
    }
  }
}
const readStream = (signal, onOpen, onAlert) => readSse("/monitoring/stream", signal, onOpen, (name, data) => { if (name === "alert") onAlert(data); });

export function LogLines({ lines, empty = "No log lines in this window.", label = "Log lines" }) {
  if (!lines?.length) return <p className="text-sm text-[var(--text-secondary)]">{empty}</p>;
  return <div className="log-stream" role="log" aria-label={label} aria-live="off">{lines.map((l, i) => <div key={`${l.ts}-${i}`}>
    <span className="text-[var(--text-tertiary)]">{when(l.ts)} </span>
    <span className="text-[var(--text-secondary)]">[{l.labels?.source}{l.labels?.namespace ? ` ${l.labels.namespace}` : ""}] </span>{l.line}
  </div>)}</div>;
}

export function AlertList({ alerts, selectedId, onOpen }) {
  if (!alerts.length) return <Empty title="No alerts" message="No alerts match these filters." />;
  return <ul className="space-y-2" aria-label="Alerts">{alerts.map((a) => {
    const critical = a.severity === "CRITICAL";
    return <li key={a.id}><button onClick={() => onOpen(a)} aria-pressed={selectedId === a.id}
      className={`card w-full text-left p-3 ${critical ? "row-critical" : ""} ${selectedId === a.id ? "ring-1 ring-[var(--accent)]" : ""}`} data-severity={a.severity}>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={a.severity} /><span className="font-semibold">{RULE_TITLES[a.rule] || a.rule}</span>
        <StatusPill tone={STATUS_TONE[a.status]}>{a.status === "ACKNOWLEDGED" ? "Acknowledged" : a.status === "RESOLVED" ? "Resolved" : "Open"}</StatusPill>
        {a.status === "ACKNOWLEDGED" && a.acknowledgedBy ? <span className="text-xs text-[var(--text-tertiary)]">by {a.acknowledgedBy}</span> : null}
        <span className="text-xs text-[var(--text-tertiary)] ml-auto" title={when(a.created_at)}>{ago(a.created_at)}</span>
      </div>
      <p className="text-sm mt-1 text-[var(--text-secondary)]">{alertSummary(a)}</p>
    </button></li>;
  })}</ul>;
}

export function AlertDetail({ alert, context, contextError, note, setNote, busy, onTransition }) {
  if (!alert) return <Card title="Alert details"><p className="text-sm text-[var(--text-secondary)]">Select an alert to see its details and related logs.</p></Card>;
  return <Card title={<span className="inline-flex items-center gap-2"><SeverityBadge severity={alert.severity} />{RULE_TITLES[alert.rule] || alert.rule}</span>}
    subtitle={`Alert #${alert.id}`}>
    <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-y-1.5 text-sm mb-3">
      <dt className="text-[var(--text-tertiary)]">Description</dt><dd>{alert.details?.description || alertSummary(alert)}</dd>
      <dt className="text-[var(--text-tertiary)]">Raised</dt><dd>{when(alert.created_at)}</dd>
      {alert.details?.eventAt ? <><dt className="text-[var(--text-tertiary)]">Event time</dt><dd>{when(alert.details.eventAt)}</dd></> : null}
      <dt className="text-[var(--text-tertiary)]">Affected component</dt><dd>{affectedComponent(alert)}</dd>
      <dt className="text-[var(--text-tertiary)]">Source</dt><dd>{alert.source}</dd>
      <dt className="text-[var(--text-tertiary)]">Status</dt><dd><StatusPill tone={STATUS_TONE[alert.status]}>{alert.status === "ACKNOWLEDGED" ? "Acknowledged" : alert.status === "RESOLVED" ? `Resolved ${when(alert.resolved_at)}` : "Open"}</StatusPill></dd>
      {alert.acknowledgedAt ? <><dt className="text-[var(--text-tertiary)]">Acknowledged</dt><dd>{alert.acknowledgedBy || "unknown user"} · {when(alert.acknowledgedAt)}</dd></> : null}
      {alert.project_id ? <><dt className="text-[var(--text-tertiary)]">Project</dt><dd>#{alert.project_id}</dd></> : null}
    </dl>
    {alert.note ? <pre className="text-xs whitespace-pre-wrap bg-[var(--bg-canvas)] p-2 rounded mb-3">{alert.note}</pre> : null}
    {alert.status !== "RESOLVED" ? <div className="space-y-2 mb-4">
      <textarea className="input w-full" rows={2} maxLength={2000} placeholder="Response note (optional): what you checked or changed" aria-label="Response note" value={note} onChange={(e) => setNote(e.target.value)} />
      <div className="flex gap-2">
        {alert.status === "OPEN" ? <button className="secondary-btn" disabled={busy} onClick={() => onTransition("ACKNOWLEDGED")}>Acknowledge</button> : <StatusPill tone="warn">Acknowledged</StatusPill>}
        <button className="primary-btn" disabled={busy} onClick={() => onTransition("RESOLVED")}>Resolve</button>
      </div>
    </div> : null}
    {contextError ? <p role="alert" className="text-sm text-[var(--bad-text)] mb-2">{contextError}</p> : null}
    <h3 className="text-sm font-semibold mb-1">Linked pipeline run</h3>
    {!context ? <p className="text-sm text-[var(--text-secondary)] mb-3">{contextError ? "—" : "Loading…"}</p> : context.execution
      ? <p className="text-sm mb-3">#{context.execution.id} · {context.execution.status} · {when(context.execution.started_at)}{context.execution.failure_reason ? <span className="block text-xs text-[var(--bad-text)]">{context.execution.failure_reason}</span> : null}</p>
      : <p className="text-sm text-[var(--text-secondary)] mb-3">None linked.</p>}
    <h3 className="text-sm font-semibold mb-1">Related logs (±5 minutes)</h3>
    {context?.logs?.error ? <p className="text-sm text-[var(--warn)]">{context.logs.error}</p> : null}
    {context ? <LogLines lines={context.logs?.lines} empty="No log lines around this alert." label="Related logs" /> : null}
  </Card>;
}

export function MetricsPanel({ data, error }) {
  if (error) return <ErrorState message={error} />;
  if (!data) return <Card title="Monitoring status"><p className="text-sm text-[var(--text-secondary)]">Select one project to see its cluster metrics and events.</p></Card>;
  const m = data.metrics || {};
  const nodes = m.nodes || [];
  const prom = data.alerts?.prometheus;
  return <Card title="Monitoring status and metrics" subtitle={`${data.clusterType || "Cluster"}${data.namespace ? ` · namespace ${data.namespace}` : ""} · observed ${ago(data.observedAt)}`}>
    <div className="flex flex-wrap gap-2 mb-3">
      <StatusPill tone={data.status === "observed" ? "ok" : "warn"}>{data.status === "observed" ? "Connected" : data.status === "not_deployed" ? "Not deployed" : "Not connected"}</StatusPill>
      <StatusPill tone={m.status === "observed" ? "ok" : "muted"}>Metrics: {m.status === "observed" ? "available" : "unavailable"}</StatusPill>
      {prom ? <StatusPill tone={prom.status === "observed" ? "ok" : "muted"}>Prometheus: {prom.status === "observed" ? `${prom.project.length} firing for this project` : "not connected"}</StatusPill> : null}
      {data.logs?.source ? <StatusPill tone="info">Logs: {data.logs.source}</StatusPill> : null}
    </div>
    {data.reason ? <p className="text-sm text-[var(--text-secondary)] mb-2">{data.reason}</p> : null}
    {m.status === "observed" ? <div className="space-y-3">
      {nodes.map((n) => <div key={n.name} className="grid md:grid-cols-2 gap-3"><PercentBar label={`CPU · ${n.name}`} value={n.cpuPercent} tone={n.cpuPercent > 85 ? "bad" : n.cpuPercent > 65 ? "warn" : "ok"} /><PercentBar label={`Memory · ${n.name}`} value={n.memoryPercent} tone={n.memoryPercent > 85 ? "bad" : n.memoryPercent > 65 ? "warn" : "ok"} /></div>)}
      <Table label="Pod usage" rows={m.pods || []} rowKey={(p) => p.name} empty="No pod metrics for this namespace." columns={[
        { key: "name", label: "Pod", className: "mono break-all" }, { key: "cpuMillicores", label: "CPU (m)" }, { key: "memoryMiB", label: "Memory (MiB)" }]} />
    </div> : m.reason ? <p className="text-sm text-[var(--text-secondary)]">{m.reason}</p> : null}
    {prom?.status === "observed" && prom.project.length ? <div className="mt-3"><h3 className="text-sm font-semibold mb-1">Firing Prometheus alerts</h3>
      <Table label="Prometheus alerts" rows={prom.project} rowKey={(a, i) => `${a.name}-${i}`} columns={[{ key: "name", label: "Alert" }, { key: "severity", label: "Severity", render: (a) => a.severity ? <SeverityBadge severity={a.severity === "critical" ? "CRITICAL" : a.severity === "warning" ? "MEDIUM" : "INFO"} /> : "—" }, { key: "pod", label: "Pod" }, { key: "since", label: "Since", render: (a) => when(a.since) }]} /></div> : null}
    <div className="mt-3"><h3 className="text-sm font-semibold mb-1">Recent events</h3>
      <Table label="Cluster events" rows={(data.events?.app || []).slice(0, 15)} rowKey={(e, i) => `${e.time}-${i}`} empty="No recent events in this namespace." columns={[
        { key: "time", label: "Time", render: (e) => ago(e.time) }, { key: "type", label: "Type", render: (e) => <StatusPill tone={e.type === "Warning" ? "warn" : "muted"}>{e.type}</StatusPill> },
        { key: "object", label: "Object", className: "mono break-all" }, { key: "reason", label: "Reason" }, { key: "message", label: "Message" }]} /></div>
  </Card>;
}

export default function MonitoringAlerts() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ allowAll: true, userId: user?.id });
  const project = selection.projectId;
  const [alerts, setAlerts] = useState([]), [severity, setSeverity] = useState(""), [status, setStatus] = useState("OPEN,ACKNOWLEDGED");
  const [loading, setLoading] = useState(true), [error, setError] = useState(""), [mode, setMode] = useState("connecting");
  const [selected, setSelected] = useState(null), [context, setContext] = useState(null), [contextError, setContextError] = useState("");
  const [note, setNote] = useState(""), [busy, setBusy] = useState(false);
  const [logSource, setLogSource] = useState(""), [logs, setLogs] = useState([]), [logError, setLogError] = useState(""), [tailing, setTailing] = useState(true), [logUpdated, setLogUpdated] = useState(null), [logMode, setLogMode] = useState("connecting");
  const [cluster, setCluster] = useState(null), [clusterError, setClusterError] = useState("");
  const [loki, setLoki] = useState(null);
  const filtersRef = useRef({ severity, status, project });
  filtersRef.current = { severity, status, project };
  const ready = !selection.loading && selection.projects.length > 0;

  const load = useCallback(async () => {
    try {
      const { data } = await api.get("/monitoring/alerts", { params: alertParams({ severity, status, project }) });
      setAlerts(data.alerts || []); setError("");
    } catch (e) { setError(errorText(e, "Failed to load alerts")); }
    finally { setLoading(false); }
  }, [severity, status, project]);
  useEffect(() => { if (ready) { setLoading(true); load(); } }, [load, ready]);
  useEffect(() => { setSelected(null); setLogs([]); setLogError(""); if (!logSources(project).includes(logSource)) setLogSource(""); }, [project]);

  // Live alerts: SSE first, polling fallback, SSE retried every minute.
  useEffect(() => {
    if (!ready) return undefined;
    let stopped = false, pollTimer = null, retryTimer = null, controller = null;
    const startPolling = () => { setMode("polling"); if (!pollTimer) pollTimer = setInterval(() => load(), POLL_MS); };
    const connect = () => {
      if (stopped) return;
      controller = new AbortController();
      readStream(controller.signal, () => { setMode("live"); if (pollTimer) { clearInterval(pollTimer); pollTimer = null; load(); } }, ({ alert }) => {
        setAlerts((prev) => { const rest = prev.filter((a) => a.id !== alert.id); return alertMatches(alert, filtersRef.current) ? [alert, ...rest].sort((a, b) => new Date(b.created_at) - new Date(a.created_at)) : rest; });
        setSelected((s) => (s && s.id === alert.id ? alert : s));
      }).catch(() => { if (stopped) return; startPolling(); retryTimer = setTimeout(connect, 60000); });
    };
    connect();
    return () => { stopped = true; controller?.abort(); clearInterval(pollTimer); clearTimeout(retryTimer); };
  }, [load, ready]);

  // Live log stream: SSE (GET /monitoring/logs/stream, the last 15 minutes then new lines as they arrive); when the
  // stream fails, poll GET /monitoring/logs every 5 s and try the stream again every minute.
  useEffect(() => {
    if (!ready || !tailing) return undefined;
    let active = true, since = Date.now() - 15 * 60000, poll = null, retry = null, controller = null;
    const add = (lines) => { setLogs((prev) => mergeLogLines(prev, lines || [])); setLogError(""); setLogUpdated(new Date().toISOString()); };
    const tick = async () => {
      const to = Date.now();
      try {
        const { data } = await api.get("/monitoring/logs", { params: logParams({ source: logSource, project, from: since, to }) });
        if (!active) return;
        add(data.lines); since = to - 2000; // small overlap; duplicates are dropped by mergeLogLines
      } catch (e) { if (active) setLogError(errorText(e, "Log stream unavailable (Loki not reachable).")); }
    };
    const startPolling = () => { setLogMode("polling"); if (!poll) { tick(); poll = setInterval(tick, TAIL_MS); } };
    const connect = () => {
      if (!active) return;
      controller = new AbortController();
      const q = new URLSearchParams(Object.entries({ ...logParams({ source: logSource, project }), from: undefined, to: undefined, limit: undefined, backfillMs: String(Date.now() - since) }).filter(([, v]) => v !== undefined && v !== ""));
      readSse(`/monitoring/logs/stream?${q}`, controller.signal, () => { setLogMode("live"); if (poll) { clearInterval(poll); poll = null; } }, (name, data) => {
        if (!active) return;
        if (name === "logs") { add(data.lines); since = Date.now() - 2000; }
        if (name === "status") setLogError(data.ok ? "" : data.error || "Log backend unavailable");
      }).catch(() => { if (!active) return; startPolling(); retry = setTimeout(connect, 60000); });
    };
    connect();
    return () => { active = false; controller?.abort(); clearInterval(poll); clearTimeout(retry); };
  }, [ready, tailing, logSource, project]);

  useEffect(() => {
    setCluster(null); setClusterError("");
    if (!project) return undefined;
    let active = true;
    const read = () => api.get(`/cluster/projects/${project}/monitoring`, { timeout: 30000 }).then((r) => { if (active) { setCluster(r.data); setClusterError(""); } }).catch((e) => { if (active) setClusterError(errorText(e, "Cluster monitoring data unavailable.")); });
    read();
    const t = setInterval(read, 30000);
    return () => { active = false; clearInterval(t); };
  }, [project]);

  // Loki status in plain words (reachable / unreachable / not configured), refreshed every minute.
  useEffect(() => {
    if (!ready) return undefined;
    let active = true;
    const read = () => api.get("/monitoring/logs/status").then((r) => { if (active) setLoki(r.data); }).catch(() => { if (active) setLoki({ status: "unknown", text: "Log storage status unavailable." }); });
    read();
    const t = setInterval(read, 60000);
    return () => { active = false; clearInterval(t); };
  }, [ready]);

  const openAlert = async (alert) => {
    setSelected(alert); setNote(""); setContext(null); setContextError("");
    try { setContext((await api.get(`/monitoring/alerts/${alert.id}/context`)).data); }
    catch (e) { setContextError(errorText(e, "Failed to load related logs")); }
  };
  const transition = async (next) => {
    if (!selected) return;
    setBusy(true);
    try {
      const { data } = await api.patch(`/monitoring/alerts/${selected.id}`, { status: next, note: note.trim() || undefined });
      setSelected(data.alert); setNote("");
      setAlerts((prev) => prev.map((a) => (a.id === data.alert.id ? data.alert : a)).filter((a) => alertMatches(a, filtersRef.current)));
    } catch (e) { setContextError(errorText(e, "Update failed")); }
    finally { setBusy(false); }
  };

  const count = (pred) => alerts.filter(pred).length;
  const critical = count((a) => a.severity === "CRITICAL" && a.status !== "RESOLVED");
  const modeLabel = mode === "live" ? "Live" : mode === "polling" ? `Polling every ${POLL_MS / 1000}s` : "Connecting…";
  return <div className="space-y-4">
    <PageHeader title="Monitoring and threat detection" subtitle="Security alerts, logs and cluster metrics for your projects" selector={<ProjectSelector selection={selection} allowAll />}
      actions={<><StatusPill tone={loki?.status === "reachable" ? "ok" : loki ? "warn" : "muted"}>Loki: {loki ? (loki.status === "reachable" ? "reachable" : loki.status === "not_configured" ? "not configured" : loki.status) : "checking"}</StatusPill><StatusPill tone={mode === "live" ? "ok" : mode === "polling" ? "warn" : "muted"}><Radio size={11} aria-hidden />{modeLabel}</StatusPill></>} />
    <SelectionGate selection={selection} needProject={false}>
      {critical ? <div role="alert" className="card p-3 row-critical flex items-center gap-2 text-sm"><Siren size={16} className="tone-bad" aria-hidden /><b>{critical} critical alert{critical === 1 ? "" : "s"}</b> need a response.</div> : null}
      <KpiGrid>
        <Kpi label="Open" value={loading ? null : count((a) => a.status === "OPEN")} tone="bad" />
        <Kpi label="Acknowledged" value={loading ? null : count((a) => a.status === "ACKNOWLEDGED")} tone="warn" />
        <Kpi label="Critical" value={loading ? null : count((a) => a.severity === "CRITICAL")} tone={critical ? "critical" : undefined} />
        <Kpi label="High" value={loading ? null : count((a) => a.severity === "HIGH")} />
        <Kpi label="Log lines shown" icon={Activity} value={logError ? null : logs.length} hint="Since the page opened (last 15 min at start, max 500)" />
        <Kpi label="Cluster" value={project ? (cluster ? cluster.clusterType : clusterError ? null : "…") : "All projects"} />
      </KpiGrid>
      <div className="flex flex-wrap gap-2 items-center">
        <select className="input w-auto" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity filter">{SEVERITIES.map((s) => <option key={s} value={s}>{s ? s[0] + s.slice(1).toLowerCase() : "All severities"}</option>)}</select>
        <select className="input w-auto" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status filter">{STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</select>
        <button className="secondary-btn" onClick={load}>Refresh alerts</button>
      </div>
      {error ? <ErrorState message={error} onRetry={load} /> : null}
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        <div>{loading ? <Loading label="Loading alerts…" /> : <AlertList alerts={alerts} selectedId={selected?.id} onOpen={openAlert} />}</div>
        <AlertDetail alert={selected} context={context} contextError={contextError} note={note} setNote={setNote} busy={busy} onTransition={transition} />
      </div>
      {loki && loki.status !== "reachable" ? <div role="alert" className="card p-3 text-sm flex items-center gap-2 border-[color-mix(in_srgb,var(--warn)_40%,transparent)]"><StatusPill tone="warn">Loki: {loki.status === "not_configured" ? "not configured" : loki.status === "unreachable" ? "unreachable" : "unknown"}</StatusPill>{loki.text}</div> : null}
      <Card title="Live log stream" subtitle={`${project ? `Project #${project}: backend logs with its projectId and pod logs from its namespace` : "All projects you own"} · ${!tailing ? "paused" : logMode === "live" ? "live (streaming)" : logMode === "polling" ? `polling every ${TAIL_MS / 1000}s` : "connecting…"}${logUpdated ? ` · last update ${ago(logUpdated)}` : ""}`}
        actions={<>
          <select className="input w-auto" value={logSource} onChange={(e) => { setLogSource(e.target.value); setLogs([]); }} aria-label="Log source"><option value="">All sources</option>{logSources(project).map((s) => <option key={s} value={s}>{s}</option>)}</select>
          <button className="secondary-btn inline-flex items-center gap-1.5" onClick={() => setTailing((v) => !v)}>{tailing ? <><Pause size={13} aria-hidden />Pause</> : <><Play size={13} aria-hidden />Resume</>}</button>
        </>}>
        {logError ? <p role="alert" className="text-sm text-[var(--warn)] mb-2">{logError}</p> : null}
        <LogLines lines={logs} empty={logError ? "No lines received." : "No log lines in the last 15 minutes."} label="Live log stream" />
      </Card>
      <MetricsPanel data={cluster} error={clusterError} />
    </SelectionGate>
  </div>;
}
