import { ArrowRight, ArrowUpRight, GithubLogo } from "@phosphor-icons/react";
import Reveal from "./Reveal";
import SectionHeader from "./SectionHeader";
import { REPO_URL } from "./links";

// No customers, testimonials or usage numbers exist, so the proof is what the code does (skill B8).
// Sources: services-ml/ml-sast (classes), services-ml/ml-dast (ML classes + rules), backend/services/governance/registry.js
// and config/compliance (frameworks), services/eksWorkload.js (languages).
const PIPELINE = ["SAST", "Dependency", "IaC and secrets", "Image scan and staging", "DAST", "Promote to EKS"];

const SAST_CLASSES = [
  ["CWE-89", "SQL injection"],
  ["CWE-79", "Cross site scripting"],
  ["CWE-78", "OS command injection"],
  ["CWE-22", "Path traversal"],
  ["CWE-798", "Hardcoded credentials"],
  ["CWE-502", "Unsafe deserialization"],
  ["CWE-327", "Weak cryptography"],
];

const DAST_CHECKS = [
  ["Model", "SQL injection"],
  ["Model", "Reflected cross site scripting"],
  ["Rule", "OS command injection"],
  ["Rule", "Path traversal"],
  ["Rule", "Open redirect"],
  ["Passive", "Security headers and cookies"],
];

const FRAMEWORKS = ["OWASP Top 10 (2021)", "OWASP Top 10 (2025)", "CIS Docker Benchmark 1.6.0", "CIS Controls v8"];

const STACK = ["CodeBERT", "LightGBM", "XGBoost", "scikit-learn", "FastAPI", "Trivy", "Kyverno", "Terraform", "Minikube", "AWS EKS", "Prometheus", "PostgreSQL", "React"];

function Chip({ children }) {
  return <li className="caption-4 rounded-full border border-[var(--border)] px-3 py-1 lp-muted">{children}</li>;
}

function Panel({ title, note, children, className = "", delay = 0 }) {
  return (
    <Reveal delay={delay} className={`lp-card flex flex-col gap-4 rounded-2xl p-6 ${className}`}>
      <div>
        <h3 className="title-2">{title}</h3>
        {note && <p className="caption-5 mt-1 lp-muted">{note}</p>}
      </div>
      {children}
    </Reveal>
  );
}

function Rows({ rows }) {
  return (
    <dl className="flex flex-col">
      {rows.map(([k, v]) => (
        <div key={k + v} className="flex items-center justify-between gap-4 border-[var(--border-subtle)] py-2 [&:not(:last-child)]:border-b">
          <dt className="body-6">{v}</dt>
          <dd className="caption-4 shrink-0 lp-accent">{k}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function Proof() {
  return (
    <section id="proof" aria-labelledby="proof-title" className="px-4 py-16 sm:px-6 md:py-24">
      <div className="mx-auto max-w-6xl">
        <SectionHeader id="proof-title" eyebrow="Technology" title="Exactly what runs on each push">
          CloudSentinel is a final year project at COMSATS University Islamabad, so there are no customer logos here.
          Everything below is in the source code, and you can check it.
        </SectionHeader>

        <div className="mt-12 grid gap-4 lg:grid-cols-3">
          <Panel title="The pipeline" note="Each stage has to pass its security gate before the next one starts. Findings from every stage feed the governance view." className="lg:col-span-3">
            <ol className="flex flex-wrap items-center gap-2">
              {PIPELINE.map((s, i) => (
                <li key={s} className="flex items-center gap-2">
                  <span className="body-5 rounded-lg border border-[var(--border)] bg-[var(--bg-primary)] px-3 py-2">
                    <span className="lp-accent sm:hidden" aria-hidden="true">{i + 1} </span>
                    {s}
                  </span>
                  {i < PIPELINE.length - 1 && <ArrowRight size={16} className="lp-muted hidden sm:block" aria-hidden="true" />}
                </li>
              ))}
            </ol>
          </Panel>

          <Panel title="SAST classes" note="ml-sast v3: three models, two must agree. Hardcoded credentials come from a rule based detector." delay={0.06}>
            <Rows rows={SAST_CLASSES} />
          </Panel>

          <Panel title="DAST checks" note="ml-dast v4 against the staging app. Rule and passive checks are labelled as such in results." delay={0.12}>
            <Rows rows={DAST_CHECKS} />
          </Panel>

          <Panel title="Compliance mapping" note="Mappings show where a finding touches a control. They are evidence, not a certification." delay={0.18}>
            <ul className="flex flex-col gap-2">
              {FRAMEWORKS.map((f) => (
                <li key={f} className="body-6 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-primary)] px-3 py-2">{f}</li>
              ))}
            </ul>
            <div className="mt-auto">
              <h4 className="title-4">Languages</h4>
              <ul className="mt-2 flex flex-wrap gap-2">
                <Chip>Python</Chip>
                <Chip>Node.js</Chip>
              </ul>
            </div>
          </Panel>

          <Panel title="Built with" className="lg:col-span-3" delay={0.06}>
            <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
              <ul className="flex flex-wrap gap-2">
                {STACK.map((t) => <Chip key={t}>{t}</Chip>)}
              </ul>
              <a href={REPO_URL} target="_blank" rel="noreferrer" className="lp-btn lp-btn-secondary button-sm shrink-0 self-start md:self-auto">
                <GithubLogo size={18} aria-hidden="true" />
                Read the source on GitHub
                <ArrowUpRight size={16} className="lp-btn-arrow" aria-hidden="true" />
              </a>
            </div>
          </Panel>
        </div>
      </div>
    </section>
  );
}
