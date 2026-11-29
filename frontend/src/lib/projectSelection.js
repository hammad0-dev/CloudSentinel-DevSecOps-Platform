// Project selection shared by every page: the choice is remembered per signed-in user (localStorage), a
// ?project=<id> in the address wins, and only ids from the user's own GET /projects list are ever used, so a
// stored or typed id of another user's project is ignored. Pure helpers (unit-tested) plus the React hook.
import { useEffect, useMemo, useState } from "react";
import api from "./api";

const PREFIX = "cloudsentinel_selected_project";
export const ALL = "";

export function storageKey(userId) {
  return `${PREFIX}:${userId ?? "anonymous"}`;
}

export function readStored(userId, storage = globalThis.localStorage) {
  try { return storage?.getItem(storageKey(userId)) || ""; } catch { return ""; }
}

export function writeStored(userId, projectId, storage = globalThis.localStorage) {
  try {
    if (projectId) storage?.setItem(storageKey(userId), String(projectId));
    else storage?.removeItem(storageKey(userId));
  } catch { /* storage unavailable: the choice is not remembered */ }
}

// Which project to show: the URL's, then the remembered one, then (when "All projects" is not offered) the first
// project. Anything not in the user's list is dropped.
export function resolveSelection({ projects, fromUrl, stored, allowAll }) {
  const ids = new Set((projects || []).map((p) => String(p.id)));
  if (fromUrl && ids.has(String(fromUrl))) return String(fromUrl);
  if (stored && ids.has(String(stored))) return String(stored);
  if (allowAll) return ALL;
  return projects?.length ? String(projects[0].id) : ALL;
}

function urlProject() {
  if (typeof window === "undefined") return "";
  return new URLSearchParams(window.location.search).get("project") || "";
}

function setUrlProject(projectId) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  if (projectId) url.searchParams.set("project", projectId);
  else url.searchParams.delete("project");
  window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
}

let cache = null; // { key, at, projects } for 30 s so page switches do not refetch the list

// useProjectSelection({ allowAll, userId, syncUrl, endpoint }) -> { projects, projectId, project, setProjectId, loading, error, reload }
// endpoint: "/projects" (own projects) or "/secrets/projects" (own + shared read-only, with a role per project).
export function useProjectSelection({ allowAll = false, userId, syncUrl = true, endpoint = "/projects" } = {}) {
  const key = `${userId ?? "anonymous"}|${endpoint}`;
  const [projects, setProjects] = useState(() => (cache && cache.key === key ? cache.projects : []));
  const [loading, setLoading] = useState(!(cache && cache.key === key));
  const [error, setError] = useState("");
  const [projectId, setSelected] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    const fresh = cache && cache.key === key && Date.now() - cache.at < 30000 && revision === 0;
    const apply = (list) => {
      setProjects(list);
      setSelected(resolveSelection({ projects: list, fromUrl: urlProject(), stored: readStored(userId), allowAll }));
      setLoading(false);
    };
    if (fresh) { apply(cache.projects); return () => { active = false; }; }
    setLoading(true); setError("");
    api.get(endpoint)
      .then((r) => { if (!active) return; const list = r.data?.projects || []; cache = { key, at: Date.now(), projects: list }; apply(list); })
      .catch((e) => { if (!active) return; setError(e.response?.data?.error || "Unable to load your projects."); setProjects([]); setLoading(false); });
    return () => { active = false; };
  }, [key, allowAll, revision]);

  const setProjectId = (next) => {
    const value = next ? String(next) : ALL;
    if (value && !projects.some((p) => String(p.id) === value)) return;
    if (!value && !allowAll) return;
    setSelected(value);
    writeStored(userId, value);
    if (syncUrl) setUrlProject(value);
  };

  const project = useMemo(() => projects.find((p) => String(p.id) === projectId) || null, [projects, projectId]);
  return { projects, projectId, project, setProjectId, loading, error, reload: () => { cache = null; setRevision((n) => n + 1); } };
}

export function clearProjectCache() { cache = null; }
