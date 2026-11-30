import { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "motion/react";
import { CheckCircle, Circle, CircleNotch, GitBranch, Globe } from "@phosphor-icons/react";

// Animated mock of one pipeline run. The stage names, tools and gate rules are the real ones
// (backend/services/orchestrator.js, frontend/src/utils/pipelineStages.js); the run itself is an example.
const STAGES = [
  { name: "SAST", tool: "ml-sast v3, CodeBERT ensemble", gate: "No CRITICAL or HIGH code findings" },
  { name: "Dependency", tool: "Trivy, SBOM", gate: "No blocking dependency vulnerabilities" },
  { name: "IaC and secrets", tool: "Trivy config and secret scan", gate: "No committed secrets" },
  { name: "Test environment", tool: "Minikube, Kyverno dry run", gate: "Kubernetes policies pass" },
  { name: "DAST", tool: "ml-dast v4 on the running app", gate: "No blocking findings on staging" },
  { name: "Governance", tool: "OWASP Top 10 and CIS mapping", gate: "Evidence recorded for the run" },
  { name: "Promote", tool: "AWS EKS, generated Terraform", gate: "Architecture confirmed by the owner" },
];
const DONE = STAGES.length;
const STATIC_STEP = 4; // reduced motion: DAST running, everything before it passed

function StatusIcon({ state }) {
  if (state === "passed") return <CheckCircle size={20} weight="fill" className="lp-accent shrink-0" />;
  if (state === "running") return <CircleNotch size={20} weight="bold" className="lp-spin shrink-0 text-white" />;
  return <Circle size={20} className="shrink-0 text-[#4a4a4a]" />;
}

const LABEL = { passed: "Passed", running: "Running", waiting: "Waiting" };

export default function PipelineMock() {
  const reduce = useReducedMotion();
  const [step, setStep] = useState(reduce ? STATIC_STEP : 0);
  const [visible, setVisible] = useState(false);
  const ref = useRef(null);

  // Animate only while the mock is on screen and the tab is visible.
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") return undefined;
    const io = new IntersectionObserver(([e]) => setVisible(e.isIntersecting), { threshold: 0.2 });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    if (reduce) {
      setStep(STATIC_STEP);
      return undefined;
    }
    if (!visible) return undefined;
    const id = setTimeout(() => setStep((s) => (s >= DONE ? 0 : s + 1)), step >= DONE ? 3200 : 1700);
    return () => clearTimeout(id);
  }, [step, visible, reduce]);

  const state = (i) => (i < step ? "passed" : i === step ? "running" : "waiting");
  const passed = Math.min(step, DONE);

  return (
    <figure ref={ref} className="lp-card mx-auto w-full max-w-5xl rounded-3xl p-4 text-left">
      <figcaption className="sr-only">
        Example pipeline run: SAST, Dependency, IaC and secrets, Test environment, DAST, Governance and Promote to AWS EKS.
      </figcaption>
      <div aria-hidden="true">
        <div className="flex flex-wrap items-center justify-between gap-3 px-2 pb-4">
          <div className="flex items-center gap-2">
            <GitBranch size={18} className="lp-muted" />
            <span className="title-4">main</span>
            <span className="caption-5 lp-muted">push a3f9c1e</span>
          </div>
          <span className="caption-4 rounded-full border border-[#313131] px-2 py-0.5 lp-muted">Example run</span>
        </div>

        <div className="mb-4 h-1 overflow-hidden rounded-full bg-[#272727]">
          <div
            className="h-full origin-left rounded-full bg-[#14b8a6] transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]"
            style={{ transform: `scaleX(${passed / DONE})` }}
          />
        </div>

        <div className="grid gap-4 md:grid-cols-5">
          <ol className="rounded-lg bg-[#000000] md:col-span-3">
            {STAGES.map((s, i) => {
              const st = state(i);
              return (
                <li key={s.name} className="flex items-center gap-3 border-[#1f1f1f] px-4 py-3 [&:not(:last-child)]:border-b">
                  <StatusIcon state={st} />
                  <div className="min-w-0 flex-1">
                    <p className={`title-4 ${st === "waiting" ? "lp-muted" : "text-white"}`}>{s.name}</p>
                    <p className="caption-5 truncate lp-muted">{s.tool}</p>
                  </div>
                  <span className={`caption-3 ${st === "passed" ? "lp-accent" : st === "running" ? "text-white" : "text-[#6b6b6b]"}`}>
                    {LABEL[st]}
                  </span>
                </li>
              );
            })}
          </ol>

          <div className="flex flex-col rounded-lg bg-[#000000] p-4 md:col-span-2">
            <p className="caption-3 uppercase tracking-wide lp-muted">Security gate</p>
            <ul className="mt-3 flex flex-col gap-3">
              {STAGES.map((s, i) => (
                <li key={s.gate} className={`flex items-start gap-2 transition-opacity duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] ${i < step ? "opacity-100" : "opacity-40"}`}>
                  <CheckCircle size={16} weight={i < step ? "fill" : "regular"} className={`mt-0.5 shrink-0 ${i < step ? "lp-accent" : "text-[#6b6b6b]"}`} />
                  <span className="body-6">{s.gate}</span>
                </li>
              ))}
            </ul>
            <div className="mt-auto pt-4">
              <div className={`flex items-center gap-2 rounded-md border border-[#272727] px-3 py-2 transition-opacity duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] ${step >= DONE ? "opacity-100" : "opacity-0"}`}>
                <Globe size={16} className="lp-accent shrink-0" />
                <span className="caption-4">Live URL ready and emailed to the owner</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </figure>
  );
}
