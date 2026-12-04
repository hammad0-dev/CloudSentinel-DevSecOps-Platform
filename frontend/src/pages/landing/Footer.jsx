import { Link } from "react-router-dom";
import { ArrowUpRight } from "@phosphor-icons/react";
import { Brand, NAV_SECTIONS } from "./Nav";
import { PRIVACY_URL, REPO_URL, TERMS_URL } from "./links";

// A legal link without a destination is shown visibly disabled, never as a dead link (skill B9).
function LegalLink({ href, children }) {
  if (href) {
    return <a href={href} className="body-6 lp-link">{children}</a>;
  }
  return (
    <span className="body-6 cursor-not-allowed text-[var(--text-disabled)]" aria-disabled="true" title="Coming soon">
      {children} <span className="caption-5">(coming soon)</span>
    </span>
  );
}

export default function Footer() {
  const year = new Date().getFullYear();
  return (
    <footer className="px-4 pt-16 sm:px-6" style={{ paddingBottom: "calc(env(safe-area-inset-bottom, 0px) + 48px)" }}>
      <div className="mx-auto max-w-6xl">
        <div className="grid gap-12 md:grid-cols-12">
          <div className="flex flex-col gap-4 md:col-span-5">
            <Link to="/" className="lp-link self-start text-white" aria-label="CloudSentinel home">
              <Brand />
            </Link>
            <p className="body-6 lp-muted max-w-sm">
              A DevSecOps pipeline for Python and Node.js apps: scan every push, test it in staging, deploy it to AWS EKS.
            </p>
          </div>
          <nav aria-label="Footer" className="grid grid-cols-2 gap-8 sm:grid-cols-3 md:col-span-7">
            <div>
              <h2 className="title-4">Product</h2>
              <ul className="mt-4 flex flex-col gap-3">
                {NAV_SECTIONS.map((s) => (
                  <li key={s.id}><a href={`#${s.id}`} className="body-6 lp-link">{s.label}</a></li>
                ))}
              </ul>
            </div>
            <div>
              <h2 className="title-4">Account</h2>
              <ul className="mt-4 flex flex-col gap-3">
                <li><Link to="/register" className="body-6 lp-link">Create account</Link></li>
                <li><Link to="/login" className="body-6 lp-link">Log in</Link></li>
                <li><Link to="/forgot-password" className="body-6 lp-link">Reset password</Link></li>
              </ul>
            </div>
            <div>
              <h2 className="title-4">Project</h2>
              <ul className="mt-4 flex flex-col gap-3">
                <li>
                  <a href={REPO_URL} target="_blank" rel="noreferrer" className="body-6 lp-link inline-flex items-center gap-1">
                    Source on GitHub <ArrowUpRight size={14} aria-hidden="true" />
                  </a>
                </li>
                <li><LegalLink href={PRIVACY_URL}>Privacy policy</LegalLink></li>
                <li><LegalLink href={TERMS_URL}>Terms of use</LegalLink></li>
              </ul>
            </div>
          </nav>
        </div>
        <div className="mt-12 flex flex-col gap-2 rounded-2xl border border-[var(--border-subtle)] px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
          <p className="caption-5 lp-muted">© {year} CloudSentinel</p>
          <p className="caption-5 lp-muted">A final year project at COMSATS University Islamabad</p>
        </div>
      </div>
    </footer>
  );
}
