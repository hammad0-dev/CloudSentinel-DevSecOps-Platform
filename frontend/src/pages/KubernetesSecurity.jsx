// Kubernetes (Modules 9-10): the project's workloads where they actually run.
//   GET /cluster/projects/:id/kubernetes  EKS when the project is deployed there (pods, deployments, services /
//                                          load balancer, Kyverno results), Minikube otherwise (inventory + policies)
//   GET /kubernetes/projects/:id/{rbac,usage}   Minikube RBAC and resource usage
//   AutoDeployPanel (GET /auto-deploy/:id/status): live URL, TTL countdown and Destroy for the owner on EKS
import { useEffect, useState } from "react";
import { Boxes, Box, RefreshCw, ShieldCheck } from "lucide-react";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import AutoDeployPanel from "../components/AutoDeployPanel";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, PercentBar, ProjectSelector, SelectionGate, SeverityBadge, StatusPill, Table, errorText, when } from "../components/ui";

const STATUS_TEXT = {
  not_deployed: "Not deployed: the project namespace does not exist yet.",
  not_connected: "Not connected: the cluster could not be read.",
  kyverno_not_installed: "Kyverno is not installed on this cluster, so no policy results are available.",
  metrics_unavailable: "Resource metrics are not available on this cluster.",
};
const ClusterState = ({ status }) => <StatusPill tone={status === "observed" ? "ok" : status === "not_deployed" ? "muted" : "warn"}>{status === "observed" ? "Connected" : status === "not_deployed" ? "Not deployed" : "Not connected"}</StatusPill>;

const podColumns = [
  { key: "name", label: "Pod", className: "mono break-all" },
  { key: "phase", label: "Phase", render: (p) => <StatusPill tone={p.phase === "Running" ? "ok" : p.phase === "Pending" ? "run" : p.phase === "Succeeded" ? "muted" : "bad"}>{p.phase}</StatusPill> },
  { key: "ready", label: "Ready", render: (p) => (p.ready ? "Yes" : "No") },
  { key: "restarts", label: "Restarts", render: (p) => <span className={p.restarts > 3 ? "tone-warn" : ""}>{p.restarts}</span> },
  { key: "images", label: "Images", render: (p) => <span className="mono text-xs break-all">{(p.images || []).join(", ")}</span> },
];
const deploymentColumns = [
  { key: "name", label: "Deployment", className: "mono break-all" },
  { key: "replicas", label: "Ready / desired", render: (d) => <span className={d.ready < d.desired ? "tone-warn" : "tone-ok"}>{d.ready}/{d.desired}</span> },
  { key: "available", label: "Available" },
];
const issueColumns = [
  { key: "severity", label: "Severity", render: (i) => <SeverityBadge severity={i.severity} /> },
  { key: "resource", label: "Resource", className: "break-all" }, { key: "issue", label: "Observed issue" }, { key: "recommendation", label: "Recommendation" },
];

// Minikube inventory (GET /kubernetes/projects/:id/inventory shape).
export function KubernetesPanel({ data }) {
  if (!data) return <Empty title="Select a project" message="Choose a project to see its Kubernetes workloads." />;
  if (data.status !== "observed") return <Card title="Local Minikube"><p className="text-sm">{data.status === "not_deployed" ? "Not deployed" : "Not connected"}. {data.reason || STATUS_TEXT[data.status] || ""}</p><p className="text-xs text-[var(--text-tertiary)] mt-1">Not deployed to EKS.</p></Card>;
  const c = data.counts;
  return <div className="space-y-4">
    <KpiGrid>
      <Kpi label="Cluster" value="Local Minikube" hint={data.context} />
      <Kpi label="Pods running" value={`${c.running}/${c.pods}`} tone={c.running < c.pods ? "warn" : "ok"} />
      <Kpi label="Pods ready" value={`${c.ready}/${c.pods}`} tone={c.ready < c.pods ? "warn" : "ok"} />
      <Kpi label="Replicas ready" value={`${c.readyReplicas}/${c.desiredReplicas}`} />
      <Kpi label="Namespaces" value={c.namespaces} hint={(data.namespaces || []).join(", ")} />
      <Kpi label="Security observations" value={data.issues.length} tone={data.issues.length ? "warn" : undefined} />
    </KpiGrid>
    <p className="text-xs text-[var(--text-tertiary)]">Read-only snapshot observed {when(data.observedAt)}. Project deployment scope only. Not deployed to EKS.</p>
    <div className="grid xl:grid-cols-2 gap-4">
      <Card title="Deployments"><Table label="Deployments" rows={data.deployments} rowKey={(d) => `${d.namespace}/${d.name}`} columns={deploymentColumns} /></Card>
      <Card title="Pods"><Table label="Pods" rows={data.pods} rowKey={(p) => `${p.namespace}/${p.name}`} columns={podColumns} empty="No matching pods observed." /></Card>
    </div>
    <Card title="Security observations" subtitle={`${data.assessment}. These workload checks are not scored; the compliance score below comes from Kyverno policy reports.`}>
      <Table label="Security observations" rows={data.issues} columns={issueColumns} empty="No observations from the implemented workload checks." />
    </Card>
  </div>;
}

// Kyverno: score, per-policy pass / fail and failing resources. Same shape on Minikube and EKS.
export function PolicyPanel({ data }) {
  if (!data) return null;
  if (data.status !== "observed") return <Card title="Kyverno policies"><p className="text-sm">{STATUS_TEXT[data.status] || data.reason || "Policy results unavailable."}</p></Card>;
  const score = data.compliance?.score ?? null;
  return <Card title="Kyverno policies" subtitle={`Policy report results${data.observedAt ? `, observed ${when(data.observedAt)}` : ""}`}>
    <div className="grid md:grid-cols-[16rem_minmax(0,1fr)] gap-4 mb-4">
      <div className="space-y-2"><p className="kpi-label flex items-center gap-1"><ShieldCheck size={13} aria-hidden />Kubernetes compliance score</p>
        {score === null ? <p className="text-sm text-[var(--text-secondary)]">Not available yet: {data.compliance?.text || "no policy results"}.</p>
          : <><p className={`kpi-value ${score >= 90 ? "tone-ok" : score >= 70 ? "tone-warn" : "tone-bad"}`}>{score}%</p><p className="text-xs text-[var(--text-secondary)]">{data.compliance.pass} pass · {data.compliance.fail} fail · {data.compliance.warn + data.compliance.error} warn/error · {data.compliance.skip} skipped</p></>}
      </div>
      <div className="space-y-2">{data.policies.map((p) => { const r = data.results.find((x) => x.policy === p.name) || { pass: 0, fail: 0 }; const total = r.pass + r.fail; return <PercentBar key={p.name} label={`${p.name} (${p.action})`} value={total ? (r.pass / total) * 100 : null} tone={r.fail ? "bad" : "ok"} detail={`${r.pass} pass · ${r.fail} fail${p.ready === false ? " · policy not ready" : ""}`} />; })}</div>
    </div>
    {!data.policies.length ? <p className="text-sm">No Kyverno policies are installed on this cluster.</p> : null}
    {data.results.some((r) => r.failures?.length) ? <Table label="Failing resources" rows={data.results.flatMap((r) => (r.failures || []).map((f) => ({ ...f, policy: r.policy })))} rowKey={(f, i) => `${f.policy}-${i}`} columns={[{ key: "policy", label: "Policy", className: "mono" }, { key: "resource", label: "Resource", className: "mono break-all" }, { key: "message", label: "Why it failed" }]} /> : null}
    {data.blocked?.length ? <div className="mt-3"><h3 className="text-sm font-semibold mb-1">Recent blocked admissions</h3><Table label="Blocked admissions" rows={data.blocked} rowKey={(b, i) => i} columns={[{ key: "time", label: "Time", render: (b) => when(b.time) }, { key: "policy", label: "Policy", className: "mono" }, { key: "count", label: "Count" }, { key: "message", label: "Message" }]} /></div> : null}
  </Card>;
}

export function UsagePanel({ data }) {
  if (!data) return null;
  if (data.status !== "observed") return <Card title="Resource usage"><p className="text-sm">{data.reason || STATUS_TEXT[data.status] || "Not available."}</p></Card>;
  const c = data.cluster;
  return <Card title="Resource usage" subtitle={`From ${data.source}; observed ${when(data.observedAt)}`}>
    <div className="grid md:grid-cols-2 gap-3 mb-3"><PercentBar label="Cluster CPU" value={c.cpuPercent} tone={c.cpuPercent > 85 ? "bad" : "ok"} detail={`${c.cpuMillicores ?? "—"}m of ${c.allocatableCpuMillicores ?? "—"}m`} /><PercentBar label="Cluster memory" value={c.memoryPercent} tone={c.memoryPercent > 85 ? "bad" : "ok"} detail={`${c.memoryMiB ?? "—"} MiB of ${c.allocatableMemoryMiB ?? "—"} MiB`} /></div>
    <Table label="Pod usage" rows={data.pods} rowKey={(p) => p.name} empty="No pod metrics for this namespace." columns={[{ key: "name", label: "Pod", className: "mono break-all" }, { key: "containers", label: "Containers" }, { key: "cpuMillicores", label: "CPU (m)" }, { key: "memoryMiB", label: "Memory (MiB)" }]} />
  </Card>;
}

export function RbacPanel({ data }) {
  if (!data) return null;
  if (data.status !== "observed") return <Card title="RBAC"><p className="text-sm">{STATUS_TEXT[data.status] || data.reason || "Not available."}</p></Card>;
  const s = data.summary;
  return <Card title="RBAC" actions={<StatusPill tone={s.compliant ? "ok" : "bad"}>{s.compliant ? "Least privilege" : `${s.wildcardRoles} wildcard role(s), ${s.clusterAdminBindings} cluster-admin binding(s)`}</StatusPill>}>
    <Table label="Roles" rows={data.roles} rowKey={(r) => r.name} empty={`No Roles in ${data.namespace}.`} columns={[{ key: "name", label: "Role", className: "mono" }, { key: "rules", label: "Rules", render: (r) => r.rules.map((x, i) => <div key={i} className="text-xs">{x.verbs.join(",")} on {x.resources.join(",")}</div>) }, { key: "flags", label: "Flags", render: (r) => (r.flags.length ? r.flags.map((f) => <StatusPill key={f} tone="bad">{f}</StatusPill>) : <StatusPill tone="ok">None</StatusPill>) }]} />
  </Card>;
}

// EKS view (GET /cluster/projects/:id/kubernetes with cluster "eks").
export function EksPanel({ data }) {
  if (data.status !== "observed") return <Card title="AWS EKS" actions={<ClusterState status={data.status} />}><p className="text-sm">{data.reason || STATUS_TEXT[data.status]}</p></Card>;
  const c = data.counts, lb = (data.services || []).find((s) => s.type === "LoadBalancer");
  return <div className="space-y-4">
    <KpiGrid>
      <Kpi label="Cluster" value="AWS EKS" hint={`namespace ${data.namespace}`} icon={Boxes} />
      <Kpi label="Pods running" value={`${c.running}/${c.pods}`} tone={c.running < c.pods ? "warn" : "ok"} icon={Box} />
      <Kpi label="Pods ready" value={`${c.ready}/${c.pods}`} tone={c.ready < c.pods ? "warn" : "ok"} />
      <Kpi label="Replicas ready" value={`${c.readyReplicas}/${c.desiredReplicas}`} />
      <Kpi label="Load balancer" value={lb ? (lb.loadBalancer === "assigned" ? "Assigned" : "Pending") : "None"} tone={lb?.loadBalancer === "assigned" ? "ok" : lb ? "warn" : undefined} hint={lb ? `${lb.name} · ports ${lb.ports.join(", ")}` : null} />
      <Kpi label="Kyverno score" value={data.policies?.compliance?.score != null ? `${data.policies.compliance.score}%` : null} tone={data.policies?.compliance?.score >= 90 ? "ok" : data.policies?.compliance?.score != null ? "warn" : undefined} />
    </KpiGrid>
    <p className="text-xs text-[var(--text-tertiary)]">Read-only snapshot observed {when(data.observedAt)}.</p>
    <div className="grid xl:grid-cols-2 gap-4">
      <Card title="Deployments"><Table label="Deployments" rows={data.deployments} rowKey={(d) => d.name} columns={deploymentColumns} /></Card>
      <Card title="Pods"><Table label="Pods" rows={data.pods} rowKey={(p) => p.name} columns={podColumns} empty="No pods observed." /></Card>
    </div>
    {data.issues?.length ? <Card title="Security observations"><Table label="Security observations" rows={data.issues} columns={issueColumns} /></Card> : null}
  </div>;
}

export default function KubernetesSecurity() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const { projectId } = selection;
  const [data, setData] = useState(null), [rbac, setRbac] = useState(null), [usage, setUsage] = useState(null);
  const [loading, setLoading] = useState(false), [error, setError] = useState(""), [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    setData(null); setRbac(null); setUsage(null);
    if (!projectId) return () => { active = false; };
    setLoading(true); setError("");
    api.get(`/cluster/projects/${projectId}/kubernetes`, { timeout: 30000 })
      .then((r) => {
        if (!active) return;
        setData(r.data);
        if (r.data.cluster !== "eks") for (const [path, set] of [["rbac", setRbac], ["usage", setUsage]]) api.get(`/kubernetes/projects/${projectId}/${path}`, { timeout: 30000 }).then((x) => { if (active) set(x.data); }).catch(() => { if (active) set({ status: "not_connected", reason: `${path === "rbac" ? "RBAC" : "Usage"} unavailable.` }); });
      })
      .catch((e) => { if (active) setError(errorText(e, "Kubernetes data unavailable. No cluster status verified.")); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [projectId, revision]);
  const eks = data?.cluster === "eks";
  return <div className="space-y-4">
    <PageHeader title="Kubernetes" subtitle={data ? `${data.clusterType}${data.namespace ? ` · ${data.namespace}` : ""}` : "Workloads, Kyverno policy results and RBAC for the selected project"} selector={<ProjectSelector selection={selection} />}
      actions={<button className="secondary-btn inline-flex items-center gap-1.5" disabled={loading || !projectId} onClick={() => setRevision((n) => n + 1)}><RefreshCw size={13} aria-hidden />Refresh</button>} />
    <SelectionGate selection={selection}>
      {error ? <ErrorState message={error} onRetry={() => setRevision((n) => n + 1)} /> : null}
      {loading && !data ? <Loading label="Reading the cluster…" /> : data ? <>
        {eks ? <><EksPanel data={data} /><AutoDeployPanel projectId={projectId} /><PolicyPanel data={data.policies} /></>
          : <><KubernetesPanel data={data.inventory} /><UsagePanel data={usage} /><PolicyPanel data={data.policies} /><RbacPanel data={rbac} /></>}
      </> : null}
    </SelectionGate>
  </div>;
}
