import { Brain, Detective, GitBranch, ListChecks, Rocket } from "@phosphor-icons/react";
import Reveal from "./Reveal";
import SectionHeader from "./SectionHeader";

// Every claim here is implemented: orchestrator gates, ml-sast v3 (2 of 3 models agree), ml-dast v4 rules,
// auto deploy (docs/auto-deploy.md) and governance mappings (backend/services/governance/registry.js).
const BENEFITS = [
  {
    icon: GitBranch,
    title: "Every push is checked",
    body: "Code, dependencies, the container image, infrastructure files and committed secrets are scanned on each push. A blocking finding stops the run before anything is deployed.",
    span: "lg:col-span-3",
  },
  {
    icon: Brain,
    title: "Fewer false alarms",
    body: "SAST runs three trained models, including CodeBERT, and reports a finding only when two of them agree. Each finding names the file, line, severity and CWE.",
    span: "lg:col-span-3",
  },
  {
    icon: Detective,
    title: "Tested while it runs",
    body: "Your app is deployed to a Minikube staging cluster and probed for SQL injection, cross site scripting, command injection, path traversal and open redirects.",
    span: "lg:col-span-2",
  },
  {
    icon: Rocket,
    title: "Cloud deploys you control",
    body: "Confirm the detected architecture once. After that, passing pushes deploy to AWS EKS, and you can destroy the deployment at any time.",
    span: "lg:col-span-2",
  },
  {
    icon: ListChecks,
    title: "Evidence for every run",
    body: "Findings are mapped to OWASP Top 10, CIS Docker Benchmark and CIS Controls, with an execution report for each pipeline run.",
    span: "lg:col-span-2",
  },
];

export default function Benefits() {
  return (
    <section id="benefits" aria-labelledby="benefits-title" className="px-4 py-16 sm:px-6 md:py-24">
      <div className="mx-auto max-w-6xl">
        <SectionHeader id="benefits-title" eyebrow="Benefits" title="Security checks that run themselves">
          You keep writing code. CloudSentinel runs the scanners, the staging cluster and the deployment for you.
        </SectionHeader>
        <ul className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-6">
          {BENEFITS.map((b, i) => (
            <Reveal as="li" key={b.title} delay={i * 0.06} className={`lp-card lp-card-hover flex flex-col gap-4 rounded-2xl p-6 ${b.span} ${i === 4 ? "md:col-span-2" : ""}`}>
              <span className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-primary)]">
                <b.icon size={22} weight="duotone" className="lp-accent" aria-hidden="true" />
              </span>
              <h3 className="heading-6">{b.title}</h3>
              <p className="body-6 lp-muted">{b.body}</p>
            </Reveal>
          ))}
        </ul>
      </div>
    </section>
  );
}
