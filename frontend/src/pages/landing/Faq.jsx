import { Plus } from "@phosphor-icons/react";
import Reveal from "./Reveal";
import SectionHeader from "./SectionHeader";

// Answers are checked against the code: ml-sast README (file types), ml-sast v3 model card (timing, 2 of 3 rule),
// ML_*_TIMEOUT_MS (1,800 s), services/deployment.js (generated Dockerfile and manifests), docs/auto-deploy.md
// (confirmation, gates, cost limit, rollback, emails, 8 hour auto destroy), governance registry (frameworks).
export const FAQS = [
  {
    q: "Which languages does CloudSentinel support?",
    a: "Python and Node.js. SAST reads .py, .js, .mjs, .cjs and .jsx files; TypeScript files are not analyzed yet. Projects in other languages are not deployed.",
  },
  {
    q: "Aren't security scanners slow and noisy?",
    a: "SAST reports a finding only when two of its three models agree, and MEDIUM and LOW code findings are reported without blocking the run. On the small test apps used in our evaluation, the SAST stage took 4 to 6 seconds. Larger repositories take longer, and a stage stops after 30 minutes.",
  },
  {
    q: "Do I have to set up scanners or a cloud account?",
    a: "No. The scanners, the ML models, the Minikube staging cluster and the Terraform all run on the CloudSentinel side. If your repository has no Dockerfile or Kubernetes manifests, CloudSentinel writes them. Deployments go to a shared AWS EKS cluster run by the CloudSentinel administrator, so you do not need your own AWS account.",
  },
  {
    q: "I don't trust automatic deployment. What stops a bad deploy?",
    a: "Nothing reaches AWS until you confirm the detected architecture. After that, only a run that passed every gate is deployed. The Terraform plan is checked with Trivy and against a cost limit, the manifests are checked against Kyverno policies, and a failed health check rolls the release back. You get an email at every step, you can switch to manual approval, and you can destroy the deployment at any time.",
  },
  {
    q: "What does it deploy to?",
    a: "Two places. Every push is deployed to a Minikube staging cluster so DAST can test the running app. After you confirm the architecture, passing pushes go to AWS EKS behind a public load balancer URL, which CloudSentinel emails to you.",
  },
  {
    q: "What happens when a scan finds something?",
    a: "The run stops at that stage and is marked as blocked. You get an email with the result of each stage and a link to the report. Each finding shows the file and line or the endpoint, its severity and its CWE. Fix it and push again; the next push runs the whole pipeline.",
  },
  {
    q: "Which compliance frameworks are mapped?",
    a: "OWASP Top 10 (2021 and 2025), CIS Docker Benchmark 1.6.0 and CIS Controls v8. A mapping shows which control a finding touches. It is evidence for a review, not a certification.",
  },
  {
    q: "Can I scan a private repository?",
    a: "Yes. Add a GitHub personal access token when you create the project. CloudSentinel uses it to clone the repository and to register the push webhook.",
  },
  {
    q: "How long does a deployment stay up?",
    a: "By default, 8 hours from your confirmation. You get a warning email 30 minutes before it is destroyed, and the next passing push deploys it again. You can destroy it earlier from the Cloud page or from the link in the email.",
  },
];

const schema = {
  "@context": "https://schema.org",
  "@type": "FAQPage",
  mainEntity: FAQS.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: f.a } })),
};

export default function Faq() {
  return (
    <section id="faq" aria-labelledby="faq-title" className="px-4 py-16 sm:px-6 md:py-24">
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema) }} />
      <div className="mx-auto grid max-w-6xl gap-12 lg:grid-cols-12">
        <div className="lg:col-span-4">
          <div className="lg:sticky lg:top-24">
            <SectionHeader id="faq-title" eyebrow="FAQ" title="Questions before you connect a repo" align="left">
              The honest answers, including what CloudSentinel does not do yet.
            </SectionHeader>
          </div>
        </div>
        <Reveal className="lg:col-span-8">
          <ul className="flex flex-col gap-2">
            {FAQS.map((f) => (
              <li key={f.q}>
                <details className="lp-faq lp-card group rounded-2xl">
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-4 rounded-2xl px-6 py-4 [&::-webkit-details-marker]:hidden">
                    <h3 className="title-3">{f.q}</h3>
                    <Plus size={18} weight="bold" className="lp-faq-icon shrink-0 lp-muted" aria-hidden="true" />
                  </summary>
                  <p className="lp-faq-answer body-6 lp-muted px-6 pb-6">{f.a}</p>
                </details>
              </li>
            ))}
          </ul>
        </Reveal>
      </div>
    </section>
  );
}
