// Secrets and credentials (SRS FR-20.1-20.6). Real data only; secret VALUES are never requested or shown.
//   GET  /secrets/projects                          own projects + projects shared with the user (read-only member)
//   GET  /secrets/projects/:id                      metadata, effective policy (own or inherited from its type), role,
//                                                   canEditPolicies / canRotate per row, last rotation, injection
//   PUT  /secrets/projects/:id/policies             rotation days / expiry date of one secret (Minikube and EKS)
//   PUT  /secrets/projects/:id/type-policies        rotation days per Secret type (inherited by new secrets)
//   POST /secrets/projects/:id/:name/rotate         rotate (Kubernetes Secret or AWS Secrets Manager)
//   GET|POST|DELETE /secrets/projects/:id/members   read-only members
//   GET  /governance/findings?project=&search=      hardcoded secrets found by SAST / IaC
// Buttons follow the role the API returns: members see everything masked and no actions.
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, KeyRound, Lock, Plus, RotateCw, UserMinus, UserPlus } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, ProjectSelector, SelectionGate, SeverityBadge, StatusPill, Table, errorText, when } from "../components/ui";
import { hardcodedSecretFindings, secretWarnings } from "../utils/views";

const EXPIRY_TONE = { EXPIRED: "bad", EXPIRING_SOON: "warn", OK: "ok", NOT_SET: "muted" };
const ROTATION_TONE = { OVERDUE: "bad", WITHIN_POLICY: "ok", NO_POLICY: "muted", UNKNOWN: "muted" };
const ROLE_TEXT = { owner: "Project owner", admin: "Platform admin", member: "Read-only member" };
const HARDCODED_SEARCHES = ["CWE-798", "CWE-259", "secret", "password", "credential"];
const VIA = { envFrom: "all keys as environment variables", env: "one key as an environment variable", volume: "mounted as files", imagePullSecret: "image pull secret" };

// What the signed-in user may do, from the API's answer (never guessed).
export function secretPermissions(data) {
  return { role: data?.role || null, canEditPolicies: data?.canEditPolicies === true, canRotate: data?.canRotate === true, canManageMembers: data?.canManageMembers === true };
}

function PolicyEditor({ secret, projectId, onSaved, onCancel }) {
  const own = secret.policy && !secret.policy.inherited ? secret.policy : null;
  const [rotationDays, setRotationDays] = useState(own?.rotationDays ?? "");
  const [expiresAt, setExpiresAt] = useState(own?.expiresAt ?? "");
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
      {own ? <button className="secondary-btn text-xs" disabled={busy} onClick={() => save(true)}>Clear</button> : null}
      <button className="secondary-btn text-xs" disabled={busy} onClick={onCancel}>Cancel</button>
    </div>
    {error ? <p role="alert" className="text-xs text-[var(--bad-text)]">{error}</p> : null}
  </div>;
}

// Rotation policy per Secret type: stored once per type; secrets without their own policy (including new ones) inherit it.
export function TypePolicies({ secrets, typePolicies, projectId, canEdit, onSaved }) {
  const types = [...new Set([...secrets.map((s) => s.type || "Opaque"), ...typePolicies.map((t) => t.type)])].sort();
  const current = Object.fromEntries(typePolicies.map((t) => [t.type, t.rotationDays]));
  const [days, setDays] = useState({}), [busy, setBusy] = useState(""), [msg, setMsg] = useState("");
  const save = async (type, clear) => {
    setBusy(type); setMsg("");
    try {
      await api.put(`/secrets/projects/${projectId}/type-policies`, { type, rotationDays: clear ? null : Number(days[type] ?? current[type]) });
      setMsg(clear ? `Type policy for ${type} removed.` : `Secrets of type ${type} now rotate every ${days[type] ?? current[type]} days unless they have their own policy.`);
      onSaved();
    } catch (e) { setMsg(errorText(e, "Type policy could not be saved")); } finally { setBusy(""); }
  };
  return <Card title="Rotation policy by secret type" subtitle="Applies to every secret of the type without its own policy, including secrets created later">
    <Table label="Rotation policy by type" rows={types.map((t) => ({ type: t, count: secrets.filter((s) => (s.type || "Opaque") === t).length, days: current[t] ?? null }))} rowKey={(r) => r.type} columns={[
      { key: "type", label: "Type", className: "mono" }, { key: "count", label: "Secrets" },
      { key: "days", label: "Rotate every", render: (r) => canEdit
        ? <label className="text-xs"><input className="input w-20 inline-block" type="number" min="1" max="3650" aria-label={`Rotation days for type ${r.type}`} value={days[r.type] ?? r.days ?? ""} onChange={(e) => setDays({ ...days, [r.type]: e.target.value })} /> days</label>
        : r.days ? `${r.days} days` : "No policy" },
      ...(canEdit ? [{ key: "apply", label: "", render: (r) => <span className="flex gap-1.5"><button className="secondary-btn text-xs" disabled={!!busy || !(days[r.type] ?? r.days)} onClick={() => save(r.type, false)}>{busy === r.type ? "Saving…" : "Save"}</button>{r.days ? <button className="secondary-btn text-xs" disabled={!!busy} onClick={() => save(r.type, true)}>Remove</button> : null}</span> }] : []),
    ]} />
    {msg ? <p role="status" className="text-xs mt-2 text-[var(--text-secondary)]">{msg}</p> : null}
  </Card>;
}

// Confirm, then POST .../rotate. Shows the API's result (target, keys, restarted deployments); never a value.
export function RotateDialog({ secret, projectId, onClose, onDone }) {
  const [busy, setBusy] = useState(false), [result, setResult] = useState(null), [error, setError] = useState("");
  const rotate = async () => {
    setBusy(true); setError("");
    try { const r = await api.post(`/secrets/projects/${projectId}/${encodeURIComponent(secret.name)}/rotate`, { namespace: secret.namespace }, { timeout: 180000 }); setResult(r.data); onDone?.(); }
    catch (e) { setError(errorText(e, "Rotation failed")); } finally { setBusy(false); }
  };
  const external = !!secret.externalSecret || /External Secrets/.test(secret.source || "");
  return <div className="fixed inset-0 z-50 bg-black/70 grid place-items-center p-4" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
    <section role="dialog" aria-modal="true" aria-labelledby="rotate-title" className="card p-5 w-full max-w-xl space-y-3">
      <h2 id="rotate-title" className="font-semibold flex items-center gap-2"><RotateCw size={16} aria-hidden />Rotate {secret.name}?</h2>
      {!result ? <>
        <p className="text-sm">{external
          ? "A new random value is written for each key in AWS Secrets Manager, the External Secrets Operator is asked to sync now, and the deployments that use the secret are restarted."
          : "A new random value is written for each key of the Kubernetes Secret, and the deployments that use the secret are restarted."}</p>
        <p className="text-sm">{secret.keysCount} key{secret.keysCount === 1 ? "" : "s"} · used by {secret.usedBy?.length ? [...new Set(secret.usedBy.map((u) => u.deployment))].join(", ") : "no deployment"}. Anything outside the cluster that uses the old value stops working.</p>
        {error ? <p role="alert" className="text-sm text-[var(--bad-text)]">{error}</p> : null}
        <div className="flex justify-end gap-2"><button className="secondary-btn" disabled={busy} onClick={onClose}>Cancel</button><button className="danger-btn" disabled={busy} onClick={rotate}>{busy ? "Rotating…" : "Rotate now"}</button></div>
      </> : <>
        <p role="status" className="text-sm tone-ok font-semibold">Rotated {when(result.rotatedAt)} by {result.rotatedBy}</p>
        <p className="text-sm">{result.keysRotated} key{result.keysRotated === 1 ? "" : "s"} in {result.target === "aws-secrets-manager" ? `AWS Secrets Manager${result.versionId ? ` (version ${result.versionId})` : ""}` : "the Kubernetes Secret"}. Restarted: {result.restarted.length ? result.restarted.join(", ") : "none"}.</p>
        <p className="text-xs text-[var(--text-tertiary)]">The new values are never shown or stored by CloudSentinel.</p>
        <div className="flex justify-end"><button autoFocus className="secondary-btn" onClick={onClose}>Close</button></div>
      </>}
    </section>
  </div>;
}

// Add a secret (POST /secrets/projects/:id/secrets). Values are typed into password fields, sent once and cleared;
// the API never returns them. The encryption line comes from the API for the chosen target.
const TARGET_TEXT = { kubernetes: "Kubernetes Secret", "aws-secrets-manager": "AWS Secrets Manager", both: "Both (Secrets Manager and Kubernetes)" };
export function AddSecretDialog({ projectId, create, onClose, onCreated }) {
  const targets = create?.targets?.length ? create.targets : ["kubernetes"];
  const [name, setName] = useState(""), [rows, setRows] = useState([{ key: "", value: "" }]), [target, setTarget] = useState(targets.includes("aws-secrets-manager") ? "aws-secrets-manager" : targets[0]);
  const [rotationDays, setRotationDays] = useState(""), [expiresAt, setExpiresAt] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState(""), [done, setDone] = useState(null);
  const set = (i, field, v) => setRows(rows.map((r, j) => (j === i ? { ...r, [field]: v } : r)));
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setError("");
    try {
      const values = Object.fromEntries(rows.filter((r) => r.key.trim()).map((r) => [r.key.trim(), r.value]));
      const r = await api.post(`/secrets/projects/${projectId}/secrets`, { name: name.trim(), values, target, rotationDays: rotationDays === "" ? null : Number(rotationDays), expiresAt: expiresAt || null }, { timeout: 180000 });
      setRows([{ key: "", value: "" }]); // values leave the page's memory
      setDone(r.data); onCreated?.();
    } catch (err) { setError(errorText(err, "The secret could not be created")); } finally { setBusy(false); }
  };
  return <div className="fixed inset-0 z-50 bg-black/70 overflow-y-auto" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
    <div className="min-h-full flex items-start justify-center p-4 pt-12">
      {done ? <section role="dialog" aria-modal="true" aria-labelledby="add-title" className="card p-5 w-full max-w-xl space-y-3">
        <h2 id="add-title" className="font-semibold">Secret {done.name} saved</h2>
        <p role="status" className="text-sm tone-ok">Stored in {TARGET_TEXT[done.target]} with {done.keys} key{done.keys === 1 ? "" : "s"}. The value is never shown again.</p>
        <p className="text-sm">{done.encryption}</p>
        {done.policy ? <p className="text-sm">Policy: {done.policy.rotationDays ? `rotate every ${done.policy.rotationDays} days` : "no rotation period"}{done.policy.expiresAt ? `, expires ${done.policy.expiresAt}` : ""}.</p> : null}
        <div className="flex justify-end"><button autoFocus className="secondary-btn" onClick={onClose}>Close</button></div>
      </section> : <form role="dialog" aria-modal="true" aria-labelledby="add-title" onSubmit={submit} className="card p-5 w-full max-w-xl space-y-3">
        <h2 id="add-title" className="font-semibold">Add a secret</h2>
        <label className="block text-sm"><span className="text-[var(--text-secondary)]">Name</span><input className="input w-full mt-1 mono" required pattern="[a-z0-9]([-a-z0-9.]*[a-z0-9])?" maxLength={63} placeholder="payments-api" value={name} onChange={(e) => setName(e.target.value.toLowerCase())} aria-label="Secret name" /></label>
        <fieldset className="space-y-2"><legend className="text-sm text-[var(--text-secondary)]">Keys and values</legend>
          {rows.map((r, i) => <div key={i} className="flex gap-2">
            <input className="input mono w-40" placeholder="API_KEY" value={r.key} onChange={(e) => set(i, "key", e.target.value)} aria-label={`Key ${i + 1}`} />
            <input className="input flex-1" type="password" autoComplete="new-password" placeholder="value" value={r.value} onChange={(e) => set(i, "value", e.target.value)} aria-label={`Value ${i + 1}`} />
            {rows.length > 1 ? <button type="button" className="secondary-btn text-xs" onClick={() => setRows(rows.filter((_, j) => j !== i))} aria-label={`Remove key ${i + 1}`}>Remove</button> : null}
          </div>)}
          {rows.length < 20 ? <button type="button" className="secondary-btn text-xs" onClick={() => setRows([...rows, { key: "", value: "" }])}>Add key</button> : null}
        </fieldset>
        <label className="block text-sm"><span className="text-[var(--text-secondary)]">Store in</span>
          <select className="input w-full mt-1" value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Store in">{targets.map((t) => <option key={t} value={t}>{TARGET_TEXT[t]}</option>)}</select>
          <span className="text-xs text-[var(--text-tertiary)] block mt-1" data-encryption>{create?.encryption?.[target]}</span></label>
        <div className="flex flex-wrap gap-3 text-sm">
          <label>Rotate every <input className="input w-20 inline-block" type="number" min="1" max="3650" value={rotationDays} onChange={(e) => setRotationDays(e.target.value)} aria-label="Rotation days" /> days</label>
          <label>Expires <input className="input w-40 inline-block" type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} aria-label="Expiry date" /></label>
        </div>
        {error ? <p role="alert" className="text-sm text-[var(--bad-text)]">{error}</p> : null}
        <div className="flex justify-end gap-2"><button type="button" className="secondary-btn" disabled={busy} onClick={onClose}>Cancel</button><button className="primary-btn" disabled={busy || !name || !rows.some((r) => r.key.trim() && r.value)}>{busy ? "Saving…" : "Save secret"}</button></div>
      </form>}
    </div>
  </div>;
}

export function SecretsTable({ data, projectId, editing, setEditing, onSaved, onRotate }) {
  return <Table label="Secrets" rows={data.secrets} rowKey={(s) => `${s.namespace}/${s.name}`} empty={`No Kubernetes Secrets in ${data.namespace || "the project namespace"}.`} columns={[
    { key: "name", label: "Secret", render: (s) => <div><span className="mono break-all">{s.name}</span><div className="text-xs text-[var(--text-tertiary)]">{s.type} · {s.namespace}</div></div> },
    { key: "value", label: "Value", render: (s) => <span className="mono inline-flex items-center gap-1" aria-label="masked value"><Lock size={11} aria-hidden />{s.value}</span> },
    { key: "source", label: "Source", render: (s) => <div>{s.source}{s.externalSecret ? <div className="text-xs"><StatusPill tone={s.externalSecret.synced ? "ok" : "warn"}>{s.externalSecret.synced ? "Synced" : "Not synced"}</StatusPill>{s.externalSecret.refreshInterval ? <span className="text-[var(--text-tertiary)] ml-1">every {s.externalSecret.refreshInterval}</span> : null}</div> : null}</div> },
    { key: "keys", label: "Keys", render: (s) => s.keysCount },
    { key: "changed", label: "Last changed", render: (s) => <div>{when(s.lastChangedAt)}{s.lastRotation ? <div className="text-xs text-[var(--text-tertiary)]">rotated by {s.lastRotation.by || "unknown"}</div> : s.ageDays !== null && s.ageDays !== undefined ? <div className="text-xs text-[var(--text-tertiary)]">created {s.ageDays} day(s) ago</div> : null}</div> },
    { key: "rotation", label: "Rotation", render: (s) => <div><StatusPill tone={ROTATION_TONE[s.rotation?.status]} title={s.rotation?.text}>{s.rotation?.text || "—"}</StatusPill>{s.policy?.inherited ? <div className="text-xs text-[var(--text-tertiary)]">from type {s.policy.fromType}</div> : null}</div> },
    { key: "expiry", label: "Expiry", render: (s) => <div><StatusPill tone={EXPIRY_TONE[s.expiry?.status]}>{s.expiry?.text || "—"}</StatusPill>{s.policy?.expiresAt ? <div className="text-xs text-[var(--text-tertiary)]">{s.policy.expiresAt}</div> : null}</div> },
    { key: "used", label: "Injected into", render: (s) => (s.usedBy?.length ? <ul className="text-xs space-y-0.5">{s.usedBy.map((u, i) => <li key={i}><span className="mono">{u.deployment}</span>{u.container ? `/${u.container}` : ""}: {VIA[u.via] || u.via}{u.variable ? ` (${u.variable})` : ""}{u.mountPath ? ` at ${u.mountPath}` : ""}</li>)}</ul> : <span className="text-xs text-[var(--text-tertiary)]">Not used by a deployment</span>) },
    { key: "actions", label: "Actions", render: (s) => {
      const key = `${s.namespace}/${s.name}`;
      if (editing === key) return <PolicyEditor secret={s} projectId={projectId} onSaved={() => { setEditing(null); onSaved(); }} onCancel={() => setEditing(null)} />;
      const actions = [
        s.canRotate ? <button key="r" className="secondary-btn text-xs inline-flex items-center gap-1" onClick={() => onRotate(s)}><RotateCw size={12} aria-hidden />Rotate</button> : null,
        s.canEditPolicies ? <button key="p" className="secondary-btn text-xs" onClick={() => setEditing(key)}>{s.policy && !s.policy.inherited ? "Edit policy" : "Set policy"}</button> : null,
      ].filter(Boolean);
      return <div className="flex flex-wrap gap-1.5">{actions.length ? actions : <span className="text-xs text-[var(--text-tertiary)]">View only</span>}
        {!s.canRotate && s.rotateBlockedReason && s.role !== "member" ? <span className="text-xs text-[var(--text-tertiary)] w-full">Rotate: {s.rotateBlockedReason}</span> : null}</div>;
    } },
  ]} />;
}

export function Members({ projectId, canManage }) {
  const [data, setData] = useState(null), [error, setError] = useState(""), [email, setEmail] = useState(""), [busy, setBusy] = useState(false), [rev, setRev] = useState(0);
  useEffect(() => { let active = true; api.get(`/secrets/projects/${projectId}/members`).then((r) => { if (active) { setData(r.data); setError(""); } }).catch((e) => { if (active) setError(errorText(e, "Members unavailable")); }); return () => { active = false; }; }, [projectId, rev]);
  const add = async (e) => { e.preventDefault(); setBusy(true); setError(""); try { await api.post(`/secrets/projects/${projectId}/members`, { email }); setEmail(""); setRev((n) => n + 1); } catch (err) { setError(errorText(err, "Member could not be added")); } finally { setBusy(false); } };
  const remove = async (id) => { setBusy(true); try { await api.delete(`/secrets/projects/${projectId}/members/${id}`); setRev((n) => n + 1); } catch (err) { setError(errorText(err, "Member could not be removed")); } finally { setBusy(false); } };
  return <Card title="Read-only members" subtitle="Members see this page with every value masked; they cannot rotate or change policies">
    {error ? <p role="alert" className="text-sm text-[var(--bad-text)] mb-2">{error}</p> : null}
    {!data ? (error ? null : <Loading label="Loading members…" rows={1} />) : <Table label="Members" rows={data.members} rowKey={(m) => m.userId} empty="No members: only you (and platform admins) can open these secrets." columns={[
      { key: "name", label: "Name" }, { key: "email", label: "Email", render: (m) => m.email || "—" }, { key: "addedAt", label: "Added", render: (m) => when(m.addedAt) },
      ...(canManage ? [{ key: "x", label: "", render: (m) => <button className="secondary-btn text-xs inline-flex items-center gap-1" disabled={busy} onClick={() => remove(m.userId)}><UserMinus size={12} aria-hidden />Remove</button> }] : []),
    ]} />}
    {canManage ? <form className="flex flex-wrap gap-2 mt-3" onSubmit={add}><input className="input flex-1 min-w-[14rem]" type="email" required placeholder="Email of a CloudSentinel user" aria-label="Member email" value={email} onChange={(e) => setEmail(e.target.value)} /><button className="secondary-btn inline-flex items-center gap-1.5" disabled={busy || !email}><UserPlus size={13} aria-hidden />Add member</button></form> : null}
  </Card>;
}

export default function SecretsManagement() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id, endpoint: "/secrets/projects" });
  const { projectId } = selection;
  const [data, setData] = useState(null), [loading, setLoading] = useState(false), [error, setError] = useState(""), [reload, setReload] = useState(0);
  const [editing, setEditing] = useState(null), [rotating, setRotating] = useState(null), [adding, setAdding] = useState(false);
  const [hardcoded, setHardcoded] = useState(null), [hardcodedError, setHardcodedError] = useState("");

  const load = useCallback(() => {
    if (!projectId) return () => {};
    let active = true;
    setLoading(true); setError("");
    api.get(`/secrets/projects/${projectId}`, { timeout: 30000 })
      .then((r) => { if (active) setData(r.data); })
      .catch((e) => { if (active) { setData(null); setError(errorText(e, "Secrets inventory unavailable.")); } })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [projectId]);
  useEffect(() => { setEditing(null); return load(); }, [load, reload]);
  useEffect(() => { setData(null); }, [projectId]);

  const shared = selection.project?.role === "member";
  useEffect(() => {
    if (!projectId || shared) { setHardcoded(null); return undefined; }
    let active = true;
    setHardcoded(null); setHardcodedError("");
    Promise.all(HARDCODED_SEARCHES.map((search) => api.get("/governance/findings", { params: { project: projectId, search, pageSize: 100 } }).then((r) => r.data.findings || [])))
      .then((lists) => { if (active) setHardcoded(hardcodedSecretFindings(lists)); })
      .catch((e) => { if (active) setHardcodedError(errorText(e, "Scanner findings unavailable.")); });
    return () => { active = false; };
  }, [projectId, shared]);

  const perms = secretPermissions(data);
  const secrets = data?.secrets || [];
  const warnings = secretWarnings(secrets);
  const observed = data?.status === "observed";
  return <div className="space-y-4">
    <PageHeader title="Secrets and credentials" subtitle="Secret metadata only. Values are never read or shown." selector={<ProjectSelector selection={selection} />}
      actions={<>{perms.canRotate && data?.status === "observed" ? <button className="primary-btn inline-flex items-center gap-1.5" onClick={() => setAdding(true)}><Plus size={14} aria-hidden />Add secret</button> : null}<button className="secondary-btn" disabled={loading || !projectId} onClick={() => setReload((n) => n + 1)}>Refresh</button></>} />
    <SelectionGate selection={selection}>
      {error ? <ErrorState message={error} onRetry={() => setReload((n) => n + 1)} /> : null}
      {loading && !data ? <Loading label="Reading secret metadata…" /> : data ? <>
        <KpiGrid>
          <Kpi label="Secrets" icon={KeyRound} value={observed ? secrets.length : null} />
          <Kpi label="Expired" value={observed ? secrets.filter((s) => s.expiry?.status === "EXPIRED").length : null} tone="bad" />
          <Kpi label="Expiring soon" value={observed ? secrets.filter((s) => s.expiry?.status === "EXPIRING_SOON").length : null} tone="warn" hint={data.expiryWarnDays ? `Within ${data.expiryWarnDays} days (email sent)` : null} />
          <Kpi label="Rotation overdue" value={observed ? secrets.filter((s) => s.rotation?.status === "OVERDUE").length : null} tone="bad" />
          <Kpi label="Hardcoded in code" value={shared ? null : hardcoded ? hardcoded.length : null} tone={hardcoded?.length ? "bad" : undefined} hint={shared ? "Owner only" : "From SAST and IaC"} />
          <Kpi label="Your access" value={ROLE_TEXT[perms.role] || "—"} hint={perms.canRotate ? "Can rotate and set policies" : "Read-only"} />
        </KpiGrid>
        <div className="flex flex-wrap gap-2 items-center text-sm">
          <StatusPill tone={observed ? "ok" : "warn"}>{observed ? "Connected" : data.status === "not_deployed" ? "Not deployed" : "Not connected"}</StatusPill>
          <span className="text-[var(--text-secondary)]">{data.clusterType}{data.context ? ` · ${data.context}` : ""} · observed {when(data.observedAt)}</span>
          {data.reason ? <span className="text-[var(--text-secondary)]">· {data.reason}</span> : null}
        </div>
        {warnings.length ? <div role="alert" className="card p-4 border-[color-mix(in_srgb,var(--warn)_40%,transparent)] space-y-1"><p className="font-semibold text-sm flex items-center gap-2"><AlertTriangle size={15} className="tone-warn" aria-hidden />Needs attention before expiry</p>
          <ul className="text-sm space-y-0.5">{warnings.map((w) => <li key={w.key} className={`tone-${w.tone}`}><span className="mono">{w.name}</span>: {w.text}</li>)}</ul></div> : null}
        {data.policiesAvailable === false ? <p className="card p-3 text-sm text-[var(--warn)]">Rotation policies and expiry dates are unavailable: the server's secret-policy tables are missing (npm run migrate:secrets).</p> : null}
        {observed ? <Card title="Secrets" subtitle="Masked list with metadata, rotation, expiry and where each secret is injected">
          <SecretsTable data={data} projectId={projectId} editing={editing} setEditing={setEditing} onSaved={() => setReload((n) => n + 1)} onRotate={setRotating} />
        </Card> : <Empty title={data.status === "not_deployed" ? "Not deployed yet" : "Cluster not reachable"} message={data.status === "not_deployed" ? "The project's namespace does not exist yet, so it has no secrets. Run the pipeline to deploy it." : data.reason || "Secret metadata could not be read."} />}
        {observed && data.typePoliciesAvailable !== false ? <TypePolicies secrets={secrets} typePolicies={data.typePolicies || []} projectId={projectId} canEdit={perms.canEditPolicies} onSaved={() => setReload((n) => n + 1)} /> : null}
        <div className="grid lg:grid-cols-2 gap-4">
          {!shared ? <Card title="Hardcoded secrets found" subtitle="SAST and IaC findings about credentials in code or configuration">
            {hardcodedError ? <ErrorState message={hardcodedError} /> : !hardcoded ? <Loading label="Searching scanner findings…" rows={1} /> : <Table label="Hardcoded secrets" rows={hardcoded} empty="No hardcoded-secret findings in the stored SAST and IaC results." columns={[
              { key: "severity", label: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
              { key: "title", label: "Finding", render: (f) => <div>{f.title}<div className="text-xs text-[var(--text-tertiary)]">{f.identity}</div></div> },
              { key: "source", label: "Scanner" }, { key: "location", label: "Location", className: "mono break-all text-xs" },
              { key: "status", label: "Status", render: (f) => <Link className="text-[var(--accent-blue)] text-xs" to={`/findings?project=${projectId}&search=${encodeURIComponent(f.identity || f.title)}`}>{f.status}</Link> },
            ]} />}
          </Card> : null}
          <Card title="Injected into the running containers" subtitle="Secrets each Deployment's pods receive (names only)">
            {data.injection?.status !== "observed" ? <p className="text-sm text-[var(--text-secondary)]">{data.injection?.reason || "Deployments could not be read."}</p>
              : <Table label="Secret injection" rows={data.injection.deployments} rowKey={(d) => d.deployment} empty="No deployments in this namespace." columns={[
                { key: "deployment", label: "Deployment", className: "mono" },
                { key: "secrets", label: "Secrets received", render: (d) => (d.secrets.length ? <ul className="text-xs space-y-0.5">{d.secrets.map((s, i) => <li key={i}><span className="mono">{s.secret}</span>: {VIA[s.via] || s.via}{s.variable ? ` (${s.variable})` : ""}{s.mountPath ? ` at ${s.mountPath}` : ""}</li>)}</ul> : "None") },
              ]} />}
          </Card>
        </div>
        <Members key={projectId} projectId={projectId} canManage={perms.canManageMembers} />
      </> : null}
      {adding ? <AddSecretDialog projectId={projectId} create={data?.create} onClose={() => setAdding(false)} onCreated={() => setReload((n) => n + 1)} /> : null}
      {rotating ? <RotateDialog secret={rotating} projectId={projectId} onClose={() => setRotating(null)} onDone={() => setReload((n) => n + 1)} /> : null}
    </SelectionGate>
  </div>;
}
