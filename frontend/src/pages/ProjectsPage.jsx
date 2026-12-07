// Projects: the signed-in user's projects with real status from GET /projects/summary (latest run, open findings,
// deployment); register (POST /projects) and delete (DELETE /projects/:id). Nothing is stored or invented locally:
// when the API is down the page says so.
import { useCallback, useEffect, useState } from "react";
import { ExternalLink, Github, Loader2, Plus, Trash2 } from "lucide-react";
import toast from "react-hot-toast";
import { Link, useNavigate } from "react-router-dom";
import api from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { clearProjectCache, writeStored } from "../lib/projectSelection";
import { Card, Empty, ErrorState, Loading, PageHeader, SeverityBadge, StatusPill, Table, ago, errorText } from "../components/ui";
import { deleteErrorMessage } from "../utils/projectErrors";
import { boardRows, runStatus } from "../utils/views";
import { LiveUrl } from "./Dashboard";

const emptyForm = { projectName: "", repositoryUrl: "", githubToken: "", description: "" };

export function validateProject(form) {
  const next = {};
  if (!form.projectName.trim()) next.projectName = "Project name is required";
  if (!form.repositoryUrl.trim()) next.repositoryUrl = "Repository URL is required";
  else if (!/^https:\/\/github\.com\/[^/\s]+\/[^/\s]+/i.test(form.repositoryUrl.trim())) next.repositoryUrl = "URL must look like https://github.com/owner/repository";
  return next;
}

export function RegisterDialog({ onClose, onCreated }) {
  const [form, setForm] = useState(emptyForm), [errors, setErrors] = useState({}), [saving, setSaving] = useState(false), [error, setError] = useState("");
  // Always opens empty, whatever the browser or a previous open left behind.
  useEffect(() => { setForm(emptyForm); setErrors({}); setError(""); }, []);
  const submit = async (e) => {
    e.preventDefault();
    const next = validateProject(form); setErrors(next);
    if (Object.keys(next).length) return;
    setSaving(true); setError("");
    try {
      const { data } = await api.post("/projects", { projectName: form.projectName.trim(), repositoryUrl: form.repositoryUrl.trim(), githubToken: form.githubToken.trim() || undefined, description: form.description.trim() });
      toast.success("Project registered"); onCreated(data.project);
    } catch (err) { setError(errorText(err, "The project could not be registered. Nothing was saved.")); } finally { setSaving(false); }
  };
  const field = (key, label, props = {}) => <label className="block text-sm"><span className="text-[var(--text-secondary)]">{label}</span>
    <input className={`input w-full mt-1 ${errors[key] ? "border-[var(--accent-red)]" : ""}`} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} aria-invalid={!!errors[key]} {...props} />
    {errors[key] ? <span className="text-xs text-[var(--accent-red)] mt-1 block">{errors[key]}</span> : null}</label>;
  return <div className="fixed inset-0 z-50 bg-black/70 overflow-y-auto" onClick={(e) => { if (e.target === e.currentTarget && !saving) onClose(); }}>
    <div className="min-h-full w-full flex items-start justify-center p-4 pt-16">
      <form role="dialog" aria-modal="true" aria-labelledby="register-title" autoComplete="off" noValidate onSubmit={submit} className="card w-full max-w-xl p-6 space-y-4">
        <h2 id="register-title" className="text-lg font-semibold">Register a project</h2>
        <p className="text-sm text-[var(--text-secondary)]">Python and Node.js repositories. Pushes to the repository run the pipeline.</p>
        {field("projectName", "Project name", { autoFocus: true, name: "cs-project-name", id: "cs-project-name", autoComplete: "off" })}
        {field("repositoryUrl", "GitHub repository URL", { placeholder: "https://github.com/owner/repository", type: "url", name: "cs-github-repository-url", id: "cs-github-repository-url", autoComplete: "off", inputMode: "url", spellCheck: false, autoCapitalize: "off" })}
        {field("githubToken", "GitHub personal access token (private repositories only)", { type: "password", name: "cs-github-pat", id: "cs-github-pat", autoComplete: "new-password", "data-lpignore": "true", "data-1p-ignore": true })}
        <label className="block text-sm"><span className="text-[var(--text-secondary)]">Description (optional)</span><textarea className="input w-full mt-1 min-h-20" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
        {error ? <p role="alert" className="text-sm text-[var(--bad-text)]">{error}</p> : null}
        <div className="flex justify-end gap-2"><button type="button" className="secondary-btn" onClick={onClose} disabled={saving}>Cancel</button><button type="submit" className="primary-btn min-w-40" disabled={saving}>{saving ? <><Loader2 size={14} className="inline mr-1 animate-spin" aria-hidden />Registering…</> : "Register project"}</button></div>
      </form>
    </div>
  </div>;
}

function DeleteDialog({ project, onClose, onDeleted }) {
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const remove = async () => {
    setBusy(true); setError("");
    try { await api.delete(`/projects/${project.id}`); toast.success("Project deleted"); onDeleted(); }
    catch (e) { setError(deleteErrorMessage(e)); } finally { setBusy(false); }
  };
  return <div className="fixed inset-0 z-50 bg-black/70 grid place-items-center p-4">
    <section role="dialog" aria-modal="true" aria-labelledby="delete-title" className="card p-5 w-full max-w-md space-y-3">
      <h2 id="delete-title" className="font-semibold">Delete {project.name}?</h2>
      <p className="text-sm">The project, its scans and pipeline history are removed from CloudSentinel. The GitHub repository is not changed.</p>
      {error ? <p role="alert" className="text-sm text-[var(--bad-text)]">{error}</p> : null}
      <div className="flex justify-end gap-2"><button className="secondary-btn" disabled={busy} onClick={onClose}>Cancel</button><button className="danger-btn" disabled={busy} onClick={remove}>{busy ? "Deleting…" : "Delete project"}</button></div>
    </section>
  </div>;
}

export function ProjectsTable({ projects, rows, onOpen, onDelete }) {
  const byId = new Map(rows.map((r) => [String(r.project.id), r]));
  return <Table label="Projects" rows={projects} rowKey={(p) => p.id} empty="No projects yet." columns={[
    { key: "name", label: "Project", render: (p) => <div><Link className="font-medium hover:underline" to={`/projects/${p.id}`} onClick={() => onOpen(p)}>{p.name}</Link>
      {p.repo_url ? <a href={p.repo_url} target="_blank" rel="noreferrer" className="text-xs text-[var(--text-secondary)] flex items-center gap-1 hover:underline break-all mt-0.5"><Github size={12} aria-hidden />{p.repo_url.replace(/^https:\/\/github\.com\//, "")}<ExternalLink size={10} aria-hidden /></a> : null}</div> },
    { key: "stack", label: "Stack", render: (p) => [p.language, p.framework].filter(Boolean).join(" · ") || <span className="text-[var(--text-tertiary)]">Not detected yet</span> },
    { key: "run", label: "Latest run", render: (p) => { const r = byId.get(String(p.id)); if (!r) return <span className="text-[var(--text-tertiary)]">—</span>; const run = r.pipelines?.[0], s = runStatus(run?.status); return <span className="inline-flex items-center gap-2"><StatusPill tone={s.tone}>{s.label}</StatusPill>{run ? <span className="text-xs text-[var(--text-tertiary)]">{ago(run.started_at)}</span> : null}</span>; } },
    { key: "open", label: "Open findings", render: (p) => { const f = byId.get(String(p.id))?.openFindings; if (!f) return <span className="text-xs text-[var(--text-tertiary)]">Not reported</span>; return f.total ? <span className="flex flex-wrap gap-1">{["CRITICAL", "HIGH", "MEDIUM", "LOW"].filter((k) => f[k]).map((k) => <SeverityBadge key={k} severity={k} count={f[k]} />)}</span> : <span className="text-xs text-[var(--text-tertiary)]">None open</span>; } },
    { key: "deploy", label: "Deployment", render: (p) => { const d = byId.get(String(p.id))?.deploy; return d ? <div className="space-y-0.5"><StatusPill tone={d.tone}>{d.label}</StatusPill><div className="text-xs"><LiveUrl view={d} /></div></div> : "—"; } },
    { key: "actions", label: "", render: (p) => <span className="flex gap-2"><Link className="secondary-btn text-xs" to={`/projects/${p.id}`} onClick={() => onOpen(p)}>Open</Link><button className="danger-btn text-xs inline-flex items-center gap-1" onClick={() => onDelete(p)}><Trash2 size={12} aria-hidden />Delete</button></span> },
  ]} />;
}

export default function ProjectsPage() {
  const { user } = useAuth() || {};
  const navigate = useNavigate();
  const [projects, setProjects] = useState([]), [board, setBoard] = useState(null), [loading, setLoading] = useState(true), [error, setError] = useState(""), [rev, setRev] = useState(0);
  const [adding, setAdding] = useState(false), [deleting, setDeleting] = useState(null);
  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const [p, s] = await Promise.all([api.get("/projects"), api.get("/projects/summary").catch(() => ({ data: null }))]);
      setProjects(p.data.projects || []); setBoard(s.data);
    } catch (e) { setError(errorText(e, "Projects could not be loaded.")); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load, rev]);
  const remember = (p) => writeStored(user?.id, String(p.id)); // opening a project makes it the selected one everywhere
  const { rows } = boardRows(board);
  return <div className="space-y-4">
    <PageHeader title="Projects" subtitle={loading ? "Loading…" : `${projects.length} registered`} actions={<button className="primary-btn inline-flex items-center gap-1.5" onClick={() => setAdding(true)}><Plus size={15} aria-hidden />Add project</button>} />
    {error ? <ErrorState message={error} onRetry={() => setRev((n) => n + 1)} /> : null}
    {loading && !projects.length ? <Loading label="Loading projects…" /> : !projects.length && !error ? <Empty title="No projects yet" message="Connect your first GitHub repository (Python or Node.js)." action={<button className="primary-btn" onClick={() => setAdding(true)}>Add project</button>} />
      : projects.length ? <Card title="Your projects" subtitle="Status from the latest pipeline run and deployment">
        <ProjectsTable projects={projects} rows={rows} onOpen={remember} onDelete={setDeleting} />
        {!board ? <p className="text-xs text-[var(--text-tertiary)] mt-2">Run, findings and deployment status are unavailable right now.</p> : null}
      </Card> : null}
    {adding ? <RegisterDialog onClose={() => setAdding(false)} onCreated={(p) => { setAdding(false); clearProjectCache(); if (p?.id) { remember(p); navigate(`/projects/${p.id}`); } else setRev((n) => n + 1); }} /> : null}
    {deleting ? <DeleteDialog project={deleting} onClose={() => setDeleting(null)} onDeleted={() => { setDeleting(null); clearProjectCache(); setRev((n) => n + 1); }} /> : null}
  </div>;
}
