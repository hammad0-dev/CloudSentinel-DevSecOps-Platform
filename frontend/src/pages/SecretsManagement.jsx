// Secrets and credentials (SRS FR-20.1-20.6). Real data only; secret VALUES are never requested or shown.
//   GET /cluster/projects/:id/secrets        metadata (EKS when deployed there, Minikube otherwise), expiry and rotation
//   PUT /secrets/projects/:id/policies       rotation days / expiry date per secret (Minikube-verified; owner or admin)
//   GET /governance/findings?project=&search= hardcoded secrets found by SAST / IaC
// Actions the user may not perform are hidden (canEditPolicies, role). Rotating a value is not an API action:
// the Rotate dialog shows the real command for the project's secret store.
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Copy, KeyRound, Lock, RotateCw } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, ProjectSelector, SelectionGate, SeverityBadge, StatusPill, Table, errorText, when } from "../components/ui";
import { hardcodedSecretFindings, secretWarnings } from "../utils/views";

const EXPIRY_TONE = { EXPIRED: "bad", EXPIRING_SOON: "warn", OK: "ok", NOT_SET: "muted" };
const ROTATION_TONE = { OVERDUE: "bad", WITHIN_POLICY: "ok", NO_POLICY: "muted", UNKNOWN: "muted" };
const HARDCODED_SEARCHES = ["CWE-798", "CWE-259", "secret", "password", "credential"];

// What the signed-in user may do on this page.
export function secretPermissions(data) {
  const role = data?.role || (data ? "owner" : null);
  const canEditPolicies = data?.cluster !== "eks" && data?.canEditPolicies === true && data?.policiesAvailable !== false;
  return { role, canEditPolicies, canRotate: role === "owner" || role === "admin" };
}

function PolicyEditor({ secret, projectId, onSaved, onCancel }) {
  const [rotationDays, setRotationDays] = useState(secret.policy?.rotationDays ?? "");
  const [expiresAt, setExpiresAt] = useState(secret.policy?.expiresAt ?? "");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const save = async (clear = false) => {
    setBusy(true); setError("");
    try {
      await api.put(`/secrets/projects/${projectId}/policies`, { namespace: secret.namespace, name: secret.name, rotationDays: clear || rotationDays === "" ? null : Number(rotationDays), expiresAt: clear || expiresAt === "" ? null : expiresAt });
      onSaved();
    } catch (e) { setError(errorText(e, "Policy could not be saved")); } finally { setBusy(false); }
  };
  return <div className="space-y-2 min-w-[14rem]">
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <label>Rotate every <input className="input w-20 inline-block" type="number" min="1" max="3650" value={rotationDays} onChange={(e) => setRotationDays(e.target.value)} aria-label={`Rotation days for ${secret.name}`} /> days</label>
      <label>Expires <input className="input w-36 inline-block" type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} aria-label={`Expiry date for ${secret.name}`} /></label>
    </div>
    <div className="flex gap-2">
      <button className="primary-btn text-xs" disabled={busy} onClick={() => save(false)}>Save</button>
      {secret.policy ? <button className="secondary-btn text-xs" disabled={busy} onClick={() => save(true)}>Clear</button> : null}
      <button className="secondary-btn text-xs" disabled={busy} onClick={onCancel}>Cancel</button>
    </div>
    {error ? <p role="alert" className="text-xs text-red-300">{error}</p> : null}
  </div>;
}

// Rotation policy per secret type: applies the same rotation period to every listed secret of that type.
export function TypePolicies({ secrets, projectId, onSaved }) {
  const types = useMemo(() => [...new Set(secrets.map((s) => s.type || "Opaque"))].sort(), [secrets]);
  const [days, setDays] = useState({}), [busy, setBusy] = useState(""), [msg, setMsg] = useState("");
  const apply = async (type) => {
    const value = Number(days[type]);
    if (!Number.isInteger(value) || value < 1 || value > 3650) { setMsg("Enter a whole number of days between 1 and 3650."); return; }
    setBusy(type); setMsg("");
    const targets = secrets.filter((s) => (s.type || "Opaque") === type);
    const failed = [];
    for (const s of targets) {
      try { await api.put(`/secrets/projects/${projectId}/policies`, { namespace: s.namespace, name: s.name, rotationDays: value, expiresAt: s.policy?.expiresAt ?? null }); }
      catch (e) { failed.push(`${s.name}: ${errorText(e, "not saved")}`); }
    }
    setBusy(""); setMsg(failed.length ? `Saved ${targets.length - failed.length} of ${targets.length}. ${failed.join("; ")}` : `Rotation every ${value} days set on ${targets.length} ${type} secret${targets.length === 1 ? "" : "s"}.`);
    onSaved();
  };
  return <Card title="Rotation policy by secret type" subtitle="Sets the rotation period on every current secret of the type. Secrets created later need their own policy.">
    <Table label="Rotation policy by type" rows={types.map((t) => ({ type: t, count: secrets.filter((s) => (s.type || "Opaque") === t).length }))} rowKey={(r) => r.type} columns={[
      { key: "type", label: "Type", className: "mono" }, { key: "count", label: "Secrets" },
      { key: "days", label: "Rotate every", render: (r) => <label className="text-xs"><input className="input w-20 inline-block" type="number" min="1" max="3650" aria-label={`Rotation days for type ${r.type}`} value={days[r.type] ?? ""} onChange={(e) => setDays({ ...days, [r.type]: e.target.value })} /> days</label> },
      { key: "apply", label: "", render: (r) => <button className="secondary-btn text-xs" disabled={!!busy} onClick={() => apply(r.type)}>{busy === r.type ? "Saving…" : "Apply to type"}</button> },
    ]} />
    {msg ? <p role="status" className="text-xs mt-2 text-[var(--text-secondary)]">{msg}</p> : null}
  </Card>;
}

function RotateDialog({ secret, rotation, onClose }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => { try { await navigator.clipboard.writeText(rotation.command); setCopied(true); } catch { setCopied(false); } };
  return <div className="fixed inset-0 z-50 bg-black/70 grid place-items-center p-4" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <section role="dialog" aria-modal="true" aria-labelledby="rotate-title" className="card p-5 w-full max-w-xl space-y-3">
      <h2 id="rotate-title" className="font-semibold flex items-center gap-2"><RotateCw size={16} aria-hidden />Rotate {secret.name}</h2>
      <p className="text-sm">{rotation?.text || "No rotation method is configured for this project's cluster."}</p>
      {rotation?.command ? <div className="flex items-center gap-2"><code className="mono text-xs bg-[var(--bg-canvas)] border border-[var(--border-subtle)] rounded px-2 py-1 break-all flex-1">{rotation.command}</code><button className="secondary-btn text-xs inline-flex items-center gap-1" onClick={copy}><Copy size={12} aria-hidden />{copied ? "Copied" : "Copy"}</button></div> : null}
      <p className="text-xs text-[var(--text-tertiary)]">CloudSentinel never reads or writes secret values from the browser. After rotating, the "last changed" time below updates on the next refresh.</p>
      <div className="flex justify-end"><button autoFocus className="secondary-btn" onClick={onClose}>Close</button></div>
    </section>
  </div>;
}

export function SecretsTable({ data, projectId, perms, editing, setEditing, onSaved, onRotate }) {
  return <Table label="Secrets" rows={data.secrets} rowKey={(s) => `${s.namespace}/${s.name}`} empty={`No Kubernetes Secrets in ${data.namespace || (data.namespaces || []).join(", ") || "the project namespace"}.`} columns={[
    { key: "name", label: "Secret", render: (s) => <div><span className="mono break-all">{s.name}</span><div className="text-xs text-[var(--text-tertiary)]">{s.type} · {s.namespace}</div></div> },
    { key: "value", label: "Value", render: (s) => <span className="mono inline-flex items-center gap-1" aria-label="masked value"><Lock size={11} aria-hidden />{s.value}</span> },
    { key: "source", label: "Source", render: (s) => <div>{s.source}{s.externalSecret ? <div className="text-xs"><StatusPill tone={s.externalSecret.synced ? "ok" : "warn"}>{s.externalSecret.synced ? "Synced" : "Not synced"}</StatusPill>{s.externalSecret.refreshInterval ? <span className="text-[var(--text-tertiary)] ml-1">every {s.externalSecret.refreshInterval}</span> : null}</div> : null}</div> },
    { key: "keys", label: "Keys", render: (s) => s.keysCount },
    { key: "changed", label: "Last changed", render: (s) => <div>{when(s.lastChangedAt)}{s.ageDays !== null && s.ageDays !== undefined ? <div className="text-xs text-[var(--text-tertiary)]">created {s.ageDays} day(s) ago</div> : null}</div> },
    { key: "rotation", label: "Rotation", render: (s) => <StatusPill tone={ROTATION_TONE[s.rotation?.status]} title={s.rotation?.text}>{s.rotation?.text || "—"}</StatusPill> },
    { key: "expiry", label: "Expiry", render: (s) => <div><StatusPill tone={EXPIRY_TONE[s.expiry?.status]}>{s.expiry?.text || "—"}</StatusPill>{s.policy?.expiresAt ? <div className="text-xs text-[var(--text-tertiary)]">{s.policy.expiresAt}</div> : null}</div> },
    { key: "actions", label: "Actions", render: (s) => {
      const key = `${s.namespace}/${s.name}`;
      if (editing === key) return <PolicyEditor secret={s} projectId={projectId} onSaved={() => { setEditing(null); onSaved(); }} onCancel={() => setEditing(null)} />;
      return <div className="flex flex-wrap gap-1.5">
        {perms.canRotate ? <button className="secondary-btn text-xs inline-flex items-center gap-1" onClick={() => onRotate(s)}><RotateCw size={12} aria-hidden />Rotate</button> : null}
        {perms.canEditPolicies ? <button className="secondary-btn text-xs" onClick={() => setEditing(key)}>{s.policy ? "Edit policy" : "Set policy"}</button> : null}
        {!perms.canRotate && !perms.canEditPolicies ? <span className="text-xs text-[var(--text-tertiary)]">View only</span> : null}
      </div>;
    } },
  ]} />;
}

export default function SecretsManagement() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const { projectId } = selection;
  const [data, setData] = useState(null), [loading, setLoading] = useState(false), [error, setError] = useState(""), [reload, setReload] = useState(0);
  const [editing, setEditing] = useState(null), [rotating, setRotating] = useState(null);
  const [hardcoded, setHardcoded] = useState(null), [hardcodedError, setHardcodedError] = useState("");

  const load = useCallback(() => {
    if (!projectId) return () => {};
    let active = true;
    setLoading(true); setError("");
    api.get(`/cluster/projects/${projectId}/secrets`, { timeout: 30000 })
      .then((r) => { if (active) setData(r.data); })
      .catch((e) => { if (active) { setData(null); setError(errorText(e, "Secrets inventory unavailable.")); } })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [projectId]);
  useEffect(() => { setData(null); setEditing(null); return load(); }, [load, reload]);

  useEffect(() => {
    if (!projectId) return undefined;
    let active = true;
    setHardcoded(null); setHardcodedError("");
    Promise.all(HARDCODED_SEARCHES.map((search) => api.get("/governance/findings", { params: { project: projectId, search, pageSize: 100 } }).then((r) => r.data.findings || [])))
      .then((lists) => { if (active) setHardcoded(hardcodedSecretFindings(lists)); })
      .catch((e) => { if (active) setHardcodedError(errorText(e, "Scanner findings unavailable.")); });
    return () => { active = false; };
  }, [projectId]);

  const perms = secretPermissions(data);
  const secrets = data?.secrets || [];
  const warnings = secretWarnings(secrets);
  const observed = data?.status === "observed";
  return <div className="space-y-4">
    <PageHeader title="Secrets and credentials" subtitle="Secret metadata only. Values are never read or shown." selector={<ProjectSelector selection={selection} />}
      actions={<button className="secondary-btn" disabled={loading || !projectId} onClick={() => setReload((n) => n + 1)}>Refresh</button>} />
    <SelectionGate selection={selection}>
      {error ? <ErrorState message={error} onRetry={() => setReload((n) => n + 1)} /> : null}
      {loading && !data ? <Loading label="Reading secret metadata…" /> : data ? <>
        <KpiGrid>
          <Kpi label="Secrets" icon={KeyRound} value={observed ? secrets.length : null} />
          <Kpi label="Expired" value={observed ? secrets.filter((s) => s.expiry?.status === "EXPIRED").length : null} tone="bad" />
          <Kpi label="Expiring soon" value={observed ? secrets.filter((s) => s.expiry?.status === "EXPIRING_SOON").length : null} tone="warn" hint={data.expiryWarnDays ? `Within ${data.expiryWarnDays} days` : null} />
          <Kpi label="Rotation overdue" value={observed ? secrets.filter((s) => s.rotation?.status === "OVERDUE").length : null} tone="bad" />
          <Kpi label="Hardcoded in code" value={hardcoded ? hardcoded.length : null} tone={hardcoded?.length ? "bad" : undefined} hint="From SAST and IaC" />
          <Kpi label="Your access" value={perms.role === "admin" ? "Platform admin" : "Project owner"} hint={perms.canEditPolicies ? "Can set policies" : "Policies read-only here"} />
        </KpiGrid>
        <div className="flex flex-wrap gap-2 items-center text-sm">
          <StatusPill tone={observed ? "ok" : "warn"}>{observed ? "Connected" : data.status === "not_deployed" ? "Not deployed" : "Not connected"}</StatusPill>
          <span className="text-[var(--text-secondary)]">{data.clusterType || "Cluster"}{data.context ? ` · ${data.context}` : ""} · observed {when(data.observedAt)}</span>
          {data.reason ? <span className="text-[var(--text-secondary)]">· {data.reason}</span> : null}
        </div>
        {warnings.length ? <div role="alert" className="card p-4 border-amber-500/40 space-y-1"><p className="font-semibold text-sm flex items-center gap-2"><AlertTriangle size={15} className="tone-warn" aria-hidden />Needs attention before expiry</p>
          <ul className="text-sm space-y-0.5">{warnings.map((w) => <li key={w.key} className={`tone-${w.tone}`}><span className="mono">{w.name}</span>: {w.text}</li>)}</ul></div> : null}
        {data.policiesAvailable === false ? <p className="card p-3 text-sm text-amber-200">Rotation policies and expiry dates are unavailable: the server's secret-policy table is missing (migration 025).</p> : null}
        {data.cluster === "eks" ? <p className="text-xs text-[var(--text-tertiary)]">This project runs on EKS. Its secrets come from AWS Secrets Manager through the External Secrets Operator; rotation and expiry policies can only be set for Minikube secrets on this server.</p> : null}
        {observed ? <Card title="Secrets" subtitle="Masked list with metadata, rotation and expiry status">
          <SecretsTable data={data} projectId={projectId} perms={perms} editing={editing} setEditing={setEditing} onSaved={() => setReload((n) => n + 1)} onRotate={setRotating} />
        </Card> : <Empty title={data.status === "not_deployed" ? "Not deployed yet" : "Cluster not reachable"} message={data.status === "not_deployed" ? "The project's namespace does not exist yet, so it has no secrets. Run the pipeline to deploy it." : data.reason || "Secret metadata could not be read."} />}
        {observed && perms.canEditPolicies && secrets.length ? <TypePolicies secrets={secrets} projectId={projectId} onSaved={() => setReload((n) => n + 1)} /> : null}
        <div className="grid lg:grid-cols-2 gap-4">
          <Card title="Hardcoded secrets found" subtitle="SAST and IaC findings about credentials in code or configuration">
            {hardcodedError ? <ErrorState message={hardcodedError} /> : !hardcoded ? <Loading label="Searching scanner findings…" rows={1} /> : <Table label="Hardcoded secrets" rows={hardcoded} empty="No hardcoded-secret findings in the stored SAST and IaC results." columns={[
              { key: "severity", label: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
              { key: "title", label: "Finding", render: (f) => <div>{f.title}<div className="text-xs text-[var(--text-tertiary)]">{f.identity}</div></div> },
              { key: "source", label: "Scanner" }, { key: "location", label: "Location", className: "mono break-all text-xs" },
              { key: "status", label: "Status", render: (f) => <Link className="text-[var(--accent-blue)] text-xs" to={`/findings?project=${projectId}&search=${encodeURIComponent(f.identity || f.title)}`}>{f.status}</Link> },
            ]} />}
          </Card>
          <Card title="Injected into the running container" subtitle="Which secrets the deployed pods receive">
            <Empty title="Not reported by the API" message="The cluster endpoints list Secret metadata but not which pods mount or inject them (envFrom / volumes), so this cannot be shown yet." />
          </Card>
        </div>
      </> : null}
      {rotating ? <RotateDialog secret={rotating} rotation={data?.rotation} onClose={() => setRotating(null)} /> : null}
    </SelectionGate>
  </div>;
}
