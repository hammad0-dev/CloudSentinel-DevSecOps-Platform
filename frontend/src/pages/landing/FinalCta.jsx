import { Link } from "react-router-dom";
import { ArrowRight } from "@phosphor-icons/react";
import Reveal from "./Reveal";

// Same primary action and risk reversal as the hero (skill A2: final CTA identical to the top).
export default function FinalCta() {
  return (
    <section aria-labelledby="cta-title" className="px-4 py-16 sm:px-6 md:py-24">
      <Reveal className="lp-card mx-auto flex max-w-6xl flex-col items-center gap-6 rounded-3xl px-6 py-16 text-center md:py-24">
        <h2 id="cta-title" className="heading-2 lp-gradient-text max-w-[680px]">
          Put your next push <br className="hidden sm:block" />
          through the pipeline
        </h2>
        <p className="body-7 lp-muted max-w-[680px]">
          Create an account, add a Python or Node.js repository and push. CloudSentinel scans it, tests it in staging and
          tells you exactly what to fix.
        </p>
        <div className="flex flex-col items-center gap-3">
          <Link to="/register" className="lp-btn lp-btn-primary lp-btn-lg button-md">
            Create your account
            <ArrowRight size={18} weight="bold" className="lp-btn-arrow" aria-hidden="true" />
          </Link>
          <p className="caption-5 lp-muted">No credit card. Nothing reaches the cloud until you confirm the architecture.</p>
          <p className="body-6 lp-muted">
            Already have an account?{" "}
            <Link to="/login" className="lp-link body-5 text-white underline decoration-[var(--border-strong)] underline-offset-4 hover:decoration-white">
              Log in
            </Link>
          </p>
        </div>
      </Reveal>
    </section>
  );
}
