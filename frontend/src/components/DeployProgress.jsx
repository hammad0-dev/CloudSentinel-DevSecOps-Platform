import { CheckCircle2, Circle, Loader2, MinusCircle, XCircle } from "lucide-react";
import { progressView } from "../utils/autoDeploy";

// Creation progress of the automatic EKS deployment, shared by the Cloud page (AutoDeployPanel) and the CI/CD page
// (LiveUrlCard): Plan -> Checks -> Apply -> Platform install -> Deploy the app -> Waiting for load balancer, with the
// current step marked (aria-current="step"). Renders nothing when no deployment is being created.
const ICON = {
  done: <CheckCircle2 size={14} className="text-[var(--ok)] shrink-0" aria-hidden />,
  current: <Loader2 size={14} className="text-[var(--run)] animate-spin shrink-0" aria-hidden />,
  failed: <XCircle size={14} className="text-[var(--bad-text)] shrink-0" aria-hidden />,
  pending: <Circle size={14} className="text-[var(--text-tertiary)] shrink-0" aria-hidden />,
  skipped: <MinusCircle size={14} className="text-[var(--text-tertiary)] shrink-0" aria-hidden />,
};
const TEXT = { done: "text-[var(--text-secondary)]", current: "font-semibold", failed: "text-[var(--bad-text)] font-semibold", pending: "text-[var(--text-tertiary)]", skipped: "text-[var(--text-tertiary)]" };

export default function DeployProgress({ status }) {
  const v = progressView(status);
  if (!v) return null;
  return <div className="space-y-1.5" data-testid="deploy-progress">
    <p className={`text-sm ${v.failed ? "text-[var(--bad-text)]" : ""}`}>{v.title}</p>
    <ol className="space-y-1" aria-label="Deployment steps">
      {v.steps.map((s) => <li key={s.key} aria-current={s.state === "current" ? "step" : undefined} className={`flex items-center gap-2 text-sm ${TEXT[s.state]}`}>
        {ICON[s.state]}<span>{s.label}</span><span className="text-xs text-[var(--text-tertiary)]">{s.text}</span>
      </li>)}
    </ol>
    {v.detail ? <p role="alert" className="text-xs text-[var(--warn)] break-words">{v.detail}</p> : null}
  </div>;
}
