import { NavLink, useLocation } from "react-router-dom";
import { Bell, ClipboardCheck, Cloud, FileCode2, FolderOpen, GitBranch, Globe, KeyRound, Layers, LayoutDashboard, LogOut, Package, Server, Settings, Shield, ShieldAlert, ShieldCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";

// Navigation order (decided): Dashboard, Projects, CI/CD, Threat model (Module 3), Security Results (SAST, Dependency/SBOM, IaC, DAST),
// Kubernetes, Cloud, Monitoring, Secrets, Compliance.
export const NAV = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/projects", label: "Projects", icon: FolderOpen },
  { to: "/cicd", label: "CI/CD", icon: GitBranch },
  { to: "/threat-model", label: "Threat model", icon: ShieldAlert },
  { group: "Security Results", icon: ShieldCheck, items: [
    { to: "/results/sast", label: "SAST", icon: FileCode2 },
    { to: "/results/dependencies", label: "Dependency / SBOM", icon: Package },
    { to: "/results/iac", label: "IaC", icon: Server },
    { to: "/results/dast", label: "DAST", icon: Globe },
  ] },
  { to: "/kubernetes", label: "Kubernetes", icon: Layers },
  { to: "/cloud", label: "Cloud", icon: Cloud },
  { to: "/monitoring", label: "Monitoring", icon: Bell },
  { to: "/secrets", label: "Secrets", icon: KeyRound },
  { to: "/compliance", label: "Compliance", icon: ClipboardCheck },
];

// Which nav entry a path belongs to (old per-project URLs keep their section highlighted).
export function activeSection(pathname) {
  if (/^\/projects\/[^/]+\/sast/.test(pathname)) return "/results/sast";
  if (/^\/projects\/[^/]+\/dast/.test(pathname)) return "/results/dast";
  if (/^\/projects\/[^/]+\/(iac|image)/.test(pathname) || pathname === "/iac") return "/results/iac";
  if (pathname === "/dependencies") return "/results/dependencies";
  if (/^\/projects\/[^/]+\/executions\//.test(pathname)) return "/cicd";
  if (/^\/projects\/[^/]+\/threat-model/.test(pathname)) return "/threat-model";
  if (["/findings", "/analytics", "/reports"].includes(pathname)) return "/dashboard";
  const hit = NAV.flatMap((n) => n.items || [n]).find((n) => pathname === n.to || pathname.startsWith(`${n.to}/`));
  return hit?.to || null;
}

function Item({ item, current, sub }) {
  const Icon = item.icon;
  return <NavLink to={item.to} aria-current={current === item.to ? "page" : undefined} className={`side-link ${sub ? "side-sub" : ""}`}>
    {!sub && Icon ? <Icon size={16} aria-hidden /> : null}<span>{item.label}</span>
  </NavLink>;
}

export default function Sidebar() {
  const { user, logout } = useAuth() || {};
  const { pathname } = useLocation();
  const current = activeSection(pathname);
  const initials = user?.fullName?.split(" ").map((s) => s[0]).join("").slice(0, 2).toUpperCase() || "CS";
  return <aside className="side-nav flex flex-col" aria-label="Main navigation">
    <div className="h-14 px-4 flex items-center gap-2 border-b border-[var(--border-subtle)]">
      <Shield size={18} className="text-[var(--accent-blue)]" aria-hidden /><span className="font-semibold tracking-wide">CloudSentinel</span>
    </div>
    <nav className="p-2 flex-1 side-list">
      {NAV.map((n) => n.group
        ? <div key={n.group} role="group" aria-label={n.group}>
            <div className="side-group flex items-center gap-2"><n.icon size={13} aria-hidden />{n.group}</div>
            {n.items.map((i) => <Item key={i.to} item={i} current={current} sub />)}
          </div>
        : <Item key={n.to} item={n} current={current} />)}
    </nav>
    <div className="p-3 border-t border-[var(--border-subtle)] space-y-2">
      <div className="flex items-center gap-2">
        <div className="w-8 h-8 rounded-full bg-[var(--accent-blue)] text-[var(--accent-text-on)] grid place-items-center text-xs font-semibold" aria-hidden>{initials}</div>
        <div className="min-w-0"><p className="text-xs truncate">{user?.fullName || "Signed in"}</p><p className="text-[11px] text-[var(--text-secondary)] truncate">{user?.email}</p></div>
      </div>
      <div className="flex gap-2">
        <NavLink to="/settings" className="secondary-btn text-xs py-1.5 flex-1 inline-flex items-center justify-center gap-1.5"><Settings size={13} aria-hidden />Settings</NavLink>
        <button onClick={logout} className="secondary-btn text-xs py-1.5 flex-1 inline-flex items-center justify-center gap-1.5"><LogOut size={13} aria-hidden />Log out</button>
      </div>
    </div>
  </aside>;
}
