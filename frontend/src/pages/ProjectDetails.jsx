// Project details: repository, stack, latest run, open findings, deployment and links to every result page; scan
// history (GET /projects/:id/scans) and recent runs (GET /projects/:id/pipelines). Real data only.
import { useEffect, useState } from "react";
import { ExternalLink, Github } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { writeStored } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Kpi, KpiGrid, Loading, PageHeader, SeverityStrip, StatusPill, Table, ago, duration, errorText, when } from "../components/ui";
import { boardRows, runStatus } from "../utils/views";
import { LiveUrl } from "./Dashboard";

const SCAN_TONE = { COMPLETED: "ok", RUNNING: "run", FAILED: "bad", BLOCKED: "bad" };

export function ProjectOverview({ project, row, scans, pipelines }) {
  const run = pipelines[0], s = runStatus(run?.status), f = row?.openFindings;
  const links = [["SAST", `/projects/${project.id}/sast`], ["Dependency / SBOM", `/results/dependencies?project=${project.id}`], ["IaC", `/results/iac?project=${project.id}`], ["DAST", `/projects/${project.id}/dast`], ["CI/CD", `/cicd?project=${project.id}`], ["Kubernetes", `/kubernetes?project=${project.id}`], ["Secrets", `/secrets?project=${project.id}`], ["Compliance", `/compliance?project=${project.id}`]];
  return <div className="space-y-4">
    <KpiGrid>
      <Kpi label="Latest run" value={run ? <StatusPill tone={s.tone}>{s.label}</StatusPill> : null} hint={run ? `#${run.id} · ${ago(run.started_at)}` : "No runs yet"} to={run ? `/projects/${project.id}/executions/${run.id}/report` : undefined} />
      <Kpi label="Open findings" value={f ? f.total : null} tone={f?.CRITICAL ? "bad" : f?.total ? "warn" : undefined} to={`/findings?project=${project.id}&status=OPEN`} />
      <Kpi label="Critical" value={f ? f.CRITICAL : null} tone={f?.CRITICAL ? "critical" : undefined} />
      <Kpi label="Deployment" value={row ? <StatusPill tone={row.deploy.tone}>{row.deploy.label}</StatusPill> : null} hint={row ? <LiveUrl view={row.deploy} /> : null} />
      <Kpi label="Scans recorded" value={scans.length} hint="Last 20" />
      <Kpi label="Registered" value={project.created_at ? new Date(project.created_at).toLocaleDateString() : null} />
    </KpiGrid>
    <div className="grid lg:grid-cols-3 gap-4">
      <Card title="Repository">
        <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-y-1.5 text-sm">
          <dt className="text-[var(--text-tertiary)]">GitHub</dt><dd>{project.repo_url ? <a href={project.repo_url} target="_blank" rel="noreferrer" className="text-[var(--accent-blue)] inline-flex items-center gap-1 hover:underline break-all"><Github size={13} aria-hidden />{project.repo_url.replace(/^https:\/\/github\.com\//, "")}<ExternalLink size={11} aria-hidden /></a> : "—"}</dd>
          <dt className="text-[var(--text-tertiary)]">Stack</dt><dd>{[project.language, project.framework].filter(Boolean).join(" · ") || "Not detected yet"}</dd>
          <dt className="text-[var(--text-tertiary)]">Database</dt><dd>{project.database_tech || "None detected"}</dd>
          <dt className="text-[var(--text-tertiary)]">Visibility</dt><dd>{project.is_private ? "Private" : "Public"}</dd>
          <dt className="text-[var(--text-tertiary)]">Webhook</dt><dd>{project.webhook_id ? "Connected" : "Not connected"}</dd>
        </dl>
      </Card>
      <Card title="Open findings by severity"><SeverityStrip counts={f || {}} empty={f ? "No open findings recorded." : "Not reported."} /></Card>
      <Card title="Results"><ul className="grid grid-cols-2 gap-2 text-sm">{links.map(([label, to]) => <li key={label}><Link className="text-[var(--accent-blue)] hover:underline" to={to}>{label}</Link></li>)}</ul></Card>
    </div>
    <Card title="Recent runs" subtitle="Last 20 pipeline executions">
      <Table label="Recent runs" rows={pipelines} empty="No pipeline runs yet. Push to the repository to start one." columns={[
        { key: "id", label: "Run", render: (p) => <Link className="text-[var(--accent-blue)] mono" to={`/projects/${project.id}/executions/${p.id}/report`}>#{p.id}</Link> },
        { key: "status", label: "Status", render: (p) => { const x = runStatus(p.status); return <StatusPill tone={x.tone}>{x.label}</StatusPill>; } },
        { key: "trigger", label: "Trigger", render: (p) => p.triggered_by || "—" },
        { key: "started", label: "Started", render: (p) => when(p.started_at) },
        { key: "duration", label: "Duration", render: (p) => duration(p.completed_at ? Date.parse(p.completed_at) - Date.parse(p.started_at) : null) || "—" },
      ]} />
    </Card>
    <Card title="Scan history" subtitle="Last 20 scans">
      <Table label="Scan history" rows={scans} empty="No scans yet." columns={[
        { key: "type", label: "Scan", render: (x) => x.scan_type || "Scan" },
        { key: "status", label: "Status", render: (x) => <StatusPill tone={SCAN_TONE[String(x.status).toUpperCase()] || "muted"}>{x.status}</StatusPill> },
        { key: "issues", label: "Issues", render: (x) => (typeof x.total_issues === "number" ? <SeverityStrip counts={{ CRITICAL: x.critical, HIGH: x.high, MEDIUM: x.medium, LOW: x.low }} empty="None" /> : "—") },
        { key: "done", label: "Finished", render: (x) => (x.completed_at ? when(x.completed_at) : "In progress") },
      ]} />
    </Card>
  </div>;
}

export default function ProjectDetails() {
  const { id } = useParams();
  const { user } = useAuth() || {};
  const [project, setProject] = useState(null), [scans, setScans] = useState([]), [pipelines, setPipelines] = useState([]), [board, setBoard] = useState(null);
  const [loading, setLoading] = useState(true), [error, setError] = useState(""), [notFound, setNotFound] = useState(false), [rev, setRev] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true); setError(""); setNotFound(false);
    Promise.all([api.get(`/projects/${id}`), api.get(`/projects/${id}/scans`).catch(() => ({ data: { scans: [] } })), api.get(`/projects/${id}/pipelines`).catch(() => ({ data: { pipelines: [] } })), api.get("/projects/summary").catch(() => ({ data: null }))])
      .then(([p, s, r, b]) => { if (!active) return; setProject(p.data.project); setScans(s.data.scans || []); setPipelines(r.data.pipelines || []); setBoard(b.data); writeStored(user?.id, String(id)); })
      .catch((e) => { if (!active) return; if (e.response?.status === 404) setNotFound(true); else setError(errorText(e, "The project could not be loaded.")); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [id, rev, user?.id]);
  const row = boardRows(board, id).rows[0] || null;
  return <div className="space-y-4">
    <PageHeader title={project?.name || "Project"} subtitle="Project details" actions={<Link className="secondary-btn" to="/projects">All projects</Link>} />
    {error ? <ErrorState message={error} onRetry={() => setRev((n) => n + 1)} /> : null}
    {loading && !project ? <Loading label="Loading project…" /> : notFound ? <Empty title="Project not found" message="It does not exist or belongs to another user." action={<Link className="secondary-btn" to="/projects">Back to projects</Link>} />
      : project ? <ProjectOverview project={project} row={row} scans={scans} pipelines={pipelines} /> : null}
  </div>;
}
