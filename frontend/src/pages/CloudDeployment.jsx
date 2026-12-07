// Cloud (Module 8): the project's EKS deployment (live URL, load balancer, TTL countdown, Destroy for the owner)
// from GET /auto-deploy/:id/status and GET /cluster/projects/:id/kubernetes, the AWS network snapshot
// (GET /cloud/projects/:id/network), the static deployment and the infrastructure workflow. No provider other
// than AWS is connected, and no cloud findings are asserted.
import { useEffect, useState } from "react";
import StaticDeploymentPanel from "../components/StaticDeploymentPanel";
import InfrastructureWorkflow from "../components/InfrastructureWorkflow";
import AutoDeployPanel from "../components/AutoDeployPanel";
import { routeTableLabel } from "../lib/cloudRoutes";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { useProjectSelection } from "../lib/projectSelection";
import { Card, ErrorState, Kpi, KpiGrid, Loading, PageHeader, PanelBoundary, ProjectSelector, SelectionGate, StatusPill } from "../components/ui";

export function NetworkPanel({ network, projectId }) {
  if (!network) return <Card title="AWS network"><p className="text-sm">{projectId ? `Project #${projectId}: no AWS network snapshot yet.` : "Select a project to read its AWS network."}</p></Card>;
  if (network.status !== "observed") return <Card title="AWS network"><p className="text-sm">AWS: {network.status === "not_configured" ? "Not configured" : "Not connected"}. {network.reason}</p></Card>;
  return <Card title={`Project ${network.projectId} AWS Network`} subtitle={`Read-only AWS snapshot • ${network.region} • ${network.environment} • observed ${new Date(network.observedAt).toLocaleString()}`}>
    <p className="text-xs text-[var(--text-tertiary)] mb-2">This is a point-in-time read, not continuous monitoring or a Terraform apply record.</p>
    <p className="text-sm mb-3">VPC: {network.vpc.id} | {network.vpc.cidr} | {network.vpc.state}</p>
    <div className="table-wrap"><table className="data-table text-base [&_td]:align-top"><thead><tr><th>Resource</th><th>ID</th><th>Observed configuration/status</th></tr></thead>
      <tbody>
        {network.subnets.map((s) => <tr key={s.id}><td>{s.tier} subnet</td><td className="font-mono whitespace-nowrap">{s.id}</td><td>{s.cidr} • {s.zone} • {s.state} • Auto public IP: {s.publicIpOnLaunch ? "Enabled" : "Disabled"}</td></tr>)}
        {network.internetGateways.map((g) => <tr key={g.id}><td>Internet gateway</td><td className="font-mono whitespace-nowrap">{g.id}</td><td>Attached to this VPC</td></tr>)}
        {network.routeTables.map((r) => <tr key={r.id}><td>{routeTableLabel(r, network)}</td><td className="font-mono whitespace-nowrap">{r.id}</td><td>{r.routes.map((x) => `${x.destination} → ${x.target} (${x.state})`).join("; ")}<br />Subnet associations: {r.subnets.join(", ") || "None"}</td></tr>)}
        {network.securityGroups.map((s) => <tr key={s.id}><td className="max-w-xs break-words">Security group<br /><span className="text-sm text-[var(--text-secondary)] break-all">{s.name}</span></td><td className="font-mono whitespace-nowrap">{s.id}</td><td>{s.status}</td></tr>)}
        {network.flowLogs.map((f) => <tr key={f.id}><td>Flow Log</td><td className="font-mono whitespace-nowrap">{f.id}</td><td>{f.status} • Delivery: {f.delivery} • {f.trafficType} • {f.destinationType}</td></tr>)}
      </tbody></table></div>
    {!network.flowLogs.length && <p className="text-sm mt-2">Flow Logs: Not configured.</p>}
    <p className="text-sm text-[var(--text-secondary)] mt-2">{network.findingsStatus}</p>
  </Card>;
}

// Load balancer and workload state of an EKS deployment (null when the project is not on EKS).
export function EksResources({ cluster }) {
  if (!cluster || cluster.cluster !== "eks") return null;
  const lb = (cluster.services || []).find((s) => s.type === "LoadBalancer");
  const c = cluster.counts;
  return <KpiGrid>
    <Kpi label="Runs on" value="AWS EKS" hint={cluster.namespace} />
    <Kpi label="Load balancer" value={lb ? (lb.loadBalancer === "assigned" ? "Assigned" : "Pending") : cluster.status === "observed" ? "None" : null} tone={lb?.loadBalancer === "assigned" ? "ok" : lb ? "warn" : undefined} hint={lb ? `${lb.name} · ports ${lb.ports.join(", ")}` : null} />
    <Kpi label="Pods ready" value={c ? `${c.ready}/${c.pods}` : null} tone={c && c.ready < c.pods ? "warn" : "ok"} />
    <Kpi label="Kyverno score" value={cluster.policies?.compliance?.score != null ? `${cluster.policies.compliance.score}%` : null} />
  </KpiGrid>;
}

// The AWS pill: the live EKS deployment when one is open, otherwise the network snapshot.
export function awsPill({ deployment, network, loading }) {
  const status = deployment?.status;
  if (["DEPLOYING", "ACTIVE", "DESTROYING"].includes(status)) return { tone: "ok", text: "AWS: Connected", title: "Live EKS deployment for this project" };
  if (status === "DESTROY_FAILED") return { tone: "warn", text: "AWS: Connected (destroy failed)", title: "Live EKS deployment for this project" };
  const text = loading ? "Reading…" : network?.status === "observed" ? "Snapshot available" : network?.status === "not_configured" ? "Not configured" : "Not connected";
  return { tone: network?.status === "observed" ? "ok" : "muted", text: `AWS: ${text}`, title: "AWS network snapshot" };
}

export default function CloudDeployment() {
  const { user } = useAuth() || {};
  const selection = useProjectSelection({ userId: user?.id });
  const { projectId } = selection;
  const [network, setNetwork] = useState(null), [cluster, setCluster] = useState(null), [loading, setLoading] = useState(false), [error, setError] = useState(""), [advanced, setAdvanced] = useState(false), [deployStatus, setDeployStatus] = useState(null);
  useEffect(() => {
    let active = true;
    setNetwork(null); setCluster(null); setDeployStatus(null); setLoading(false);
    if (!projectId) return () => { active = false; };
    setLoading(true); setError("");
    api.get(`/cloud/projects/${projectId}/network`, { timeout: 30000 }).then((r) => { if (active) setNetwork(r.data); }).catch(() => { if (active) setError("AWS inventory unavailable. No live status verified."); }).finally(() => { if (active) setLoading(false); });
    api.get(`/cluster/projects/${projectId}/kubernetes`, { timeout: 30000 }).then((r) => { if (active) setCluster(r.data); }).catch(() => { if (active) setCluster(null); });
    return () => { active = false; };
  }, [projectId]);
  const pill = awsPill({ deployment: deployStatus?.deployment, network, loading });
  return <div className="space-y-4">
    <PageHeader title="Cloud" subtitle="EKS deployment, AWS network and infrastructure for the selected project" selector={<ProjectSelector selection={selection} />} />
    <div className="flex flex-wrap gap-2 text-sm">
      <span title={pill.title}><StatusPill tone={pill.tone}>{pill.text}</StatusPill></span>
    </div>
    {/* Rendered outside the gate so an emailed link's dialog opens even before the project list has loaded. */}
    <PanelBoundary label="The EKS deployment panel"><AutoDeployPanel projectId={projectId} onLinkProject={selection.setProjectId} onStatus={setDeployStatus} /></PanelBoundary>
    <SelectionGate selection={selection}>
      <EksResources cluster={cluster} />
      {/* Admin and evidence detail: collapsed so the deployment and live URL stay on top. */}
      <details className="card p-4" data-advanced onToggle={(e) => setAdvanced(e.currentTarget.open)}>
        <summary className="cursor-pointer font-semibold">Advanced (admin): network, eligibility evidence, CIDR, network review and manual workload</summary>
        {advanced ? <div className="space-y-4 mt-4">
          {error ? <ErrorState message={error} /> : null}
          <PanelBoundary label="The AWS network panel">{loading ? <Loading label="Reading AWS inventory…" rows={2} /> : <NetworkPanel network={network} projectId={projectId} />}</PanelBoundary>
          {projectId ? <PanelBoundary label="The static deployment panel"><StaticDeploymentPanel key={`static-${projectId}`} projectId={projectId} /></PanelBoundary> : null}
          {projectId ? <PanelBoundary label="The infrastructure panel"><InfrastructureWorkflow key={projectId} projectId={projectId} /></PanelBoundary> : null}
          <Card title="Cloud security findings"><p className="text-sm text-[var(--text-secondary)]">No cloud security assessment is connected. No AWS, GCP or Azure findings are asserted.</p></Card>
        </div> : null}
      </details>
    </SelectionGate>
  </div>;
}
