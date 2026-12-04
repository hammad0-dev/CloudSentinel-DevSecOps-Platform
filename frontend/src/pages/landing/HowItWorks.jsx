import { CloudArrowUp, GitBranch, MagnifyingGlass, Scales, ShieldCheck } from "@phosphor-icons/react";
import Reveal from "./Reveal";
import SectionHeader from "./SectionHeader";

// Sources: routes/projects.js (webhook), routes/sast, routes/dependency.js, routes/iac.js + services/secretScan.js,
// services/deployment.js (Dockerfile, image scan, Kyverno dry run), ml-dast, services/governance, docs/auto-deploy.md.
const STEPS = [
  {
    icon: GitBranch,
    title: "Connect your repository",
    body: "Add the GitHub URL of a Python or Node.js project. With a GitHub token, CloudSentinel registers the push webhook for you and can clone private repositories.",
    tools: ["GitHub webhook", "Python", "Node.js"],
  },
  {
    icon: MagnifyingGlass,
    title: "Every push runs the scans",
    body: "The SAST models read your source code. Trivy checks your dependencies, infrastructure files and committed secrets. A CRITICAL or HIGH code finding or a committed secret stops the run.",
    tools: ["ml-sast v3", "CodeBERT", "Trivy"],
  },
  {
    icon: ShieldCheck,
    title: "Staging and DAST",
    body: "CloudSentinel builds the container, writing a Dockerfile if you have none, scans the image, checks the manifests against Kyverno policies and deploys to Minikube. ml-dast then tests the running app.",
    tools: ["Minikube", "Kyverno", "ml-dast v4"],
  },
  {
    icon: Scales,
    title: "Governance gate",
    body: "Findings from every stage are normalized and mapped to OWASP Top 10 and CIS controls. You get an email with the result of each stage and a link to the report for the run.",
    tools: ["OWASP Top 10", "CIS", "Email report"],
  },
  {
    icon: CloudArrowUp,
    title: "Deploy to AWS EKS",
    body: "Confirm the detected architecture once. CloudSentinel plans the generated Terraform, checks it with Trivy and a cost limit, applies it and emails you the live URL. You can destroy it at any time.",
    tools: ["Terraform", "AWS EKS", "Live URL"],
  },
];

export default function HowItWorks() {
  return (
    <section id="how-it-works" aria-labelledby="how-title" className="px-4 py-16 sm:px-6 md:py-24">
      <div className="mx-auto max-w-6xl">
        <SectionHeader id="how-title" eyebrow="How it works" title="From push to production in five steps">
          Connect once. Every push after that runs the whole pipeline, and nothing moves forward until its gate passes.
        </SectionHeader>
        <ol className="mt-12 flex flex-col gap-4">
          {STEPS.map((s, i) => (
            <Reveal as="li" key={s.title} delay={i * 0.06} className="lp-card lp-card-hover grid gap-4 rounded-2xl p-6 md:grid-cols-12 md:items-center md:gap-6">
              <div className="flex items-center gap-4 md:col-span-4">
                <span className="caption-3 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-[var(--border)] bg-[var(--bg-primary)] lp-accent" aria-hidden="true">
                  {String(i + 1).padStart(2, "0")}
                </span>
                <h3 className="heading-6 flex items-center gap-2">
                  <s.icon size={20} weight="duotone" className="lp-accent shrink-0" aria-hidden="true" />
                  {s.title}
                </h3>
              </div>
              <p className="body-6 lp-muted md:col-span-5">{s.body}</p>
              <ul className="flex flex-wrap gap-2 md:col-span-3 md:justify-end" aria-label="Tools">
                {s.tools.map((t) => (
                  <li key={t} className="caption-4 rounded-full border border-[var(--border)] px-2 py-0.5 lp-muted">{t}</li>
                ))}
              </ul>
            </Reveal>
          ))}
        </ol>
      </div>
    </section>
  );
}
