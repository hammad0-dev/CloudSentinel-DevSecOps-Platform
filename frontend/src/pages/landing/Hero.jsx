import { Link } from "react-router-dom";
import { motion, useReducedMotion } from "motion/react";
import { ArrowRight } from "@phosphor-icons/react";
import { EASE } from "./motion";
import PipelineMock from "./PipelineMock";

const PROOF = ["Python and Node.js", "ML SAST with CodeBERT", "OWASP Top 10 mapping", "Trivy, Kyverno and Terraform"];

export default function Hero() {
  const reduce = useReducedMotion();
  const rise = (delay) => ({
    initial: { opacity: 0, y: reduce ? 0 : 32 },
    animate: { opacity: 1, y: 0 },
    transition: { duration: reduce ? 0.3 : 0.7, ease: EASE, delay: reduce ? 0 : delay },
  });

  return (
    <section aria-labelledby="hero-title" className="px-4 pb-16 pt-24 sm:px-6 md:pb-24">
      <div className="mx-auto mt-8 flex max-w-6xl flex-col items-center text-center">
        <motion.p {...rise(0)} className="caption-4 inline-flex items-center gap-2 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-secondary)] px-3 py-1 lp-muted">
          <span className="h-2 w-2 rounded-full bg-[var(--accent)]" aria-hidden="true" />
          For Python and Node.js apps on GitHub
        </motion.p>

        <motion.h1 {...rise(0.06)} id="hero-title" className="heading-1 lp-gradient-text mt-6 max-w-[680px]">
          Secure every push <br className="hidden sm:block" />
          without a security team
        </motion.h1>

        <motion.p {...rise(0.12)} className="body-7 lp-muted mt-6 max-w-[680px]">
          Connect a GitHub repository. On every push, CloudSentinel scans your code, dependencies, container image and
          infrastructure, tests the running app in staging, and deploys it to AWS EKS once every security gate passes.
        </motion.p>

        <motion.div {...rise(0.18)} className="mt-8 flex flex-col items-center gap-3">
          <Link to="/register" className="lp-btn lp-btn-primary lp-btn-lg button-md">
            Create your account
            <ArrowRight size={18} weight="bold" className="lp-btn-arrow" aria-hidden="true" />
          </Link>
          <p className="caption-5 lp-muted">No credit card. Nothing reaches the cloud until you confirm the architecture.</p>
        </motion.div>

        <motion.ul {...rise(0.24)} aria-label="What CloudSentinel covers" className="mt-8 flex max-w-[680px] flex-wrap justify-center gap-2">
          {PROOF.map((p) => (
            <li key={p} className="caption-4 rounded-full border border-[var(--border-subtle)] px-3 py-1 lp-muted">{p}</li>
          ))}
        </motion.ul>

        <motion.div {...rise(0.3)} className="mt-16 w-full">
          <PipelineMock />
        </motion.div>
      </div>
    </section>
  );
}
