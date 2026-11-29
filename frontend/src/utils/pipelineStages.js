// Pipeline stage list for the CI/CD view: SAST -> Dependency -> IaC -> DAST -> Promote. The Minikube test deploy is
// not a stage of its own: DAST needs it, so it is shown inside the DAST card ("Test environment: ready/failed").
// "Promote" (promote to EKS) is shown only when the execution has a promote_result.
export const BASE_STAGES = ["SAST", "Dependency", "IaC", "DAST"];

// stages_completed without the internal "Deploy" entry (the test environment of DAST).
export function visibleCompletedStages(stagesCompleted) {
  return String(stagesCompleted || "").split(",").map((s) => s.trim()).filter((s) => s && s !== "Deploy");
}

// DAST test environment line: { status, label, stagingUrl }.
export function testEnvironmentView(pipeline, deployment) {
  const done = String(pipeline?.stages_completed || "").split(",").map((s) => s.trim());
  const own = deployment && (!deployment.pipeline_execution_id || deployment.pipeline_execution_id === pipeline?.id) ? deployment : null;
  let status = "not run";
  if (done.includes("Deploy") || own?.status === "SUCCESS") status = "ready";
  else if (pipeline?.status === "NEEDS_FIX") status = "needs fix";
  else if (pipeline?.status === "RUNNING" && done.includes("IaC")) status = "starting";
  else if (own?.status === "FAILED" || /^(Deploy stage|Test environment for DAST) failed/i.test(pipeline?.failure_reason || "")) status = "failed";
  return { status, label: `Test environment: ${status}`, stagingUrl: status === "ready" ? own?.staging_url || null : null };
}

function parseJson(v) {
  if (!v) return null;
  if (typeof v === "string") { try { return JSON.parse(v); } catch { return null; } }
  return typeof v === "object" ? v : null;
}

// NEEDS FIX details of a run, or null.
export function needsFixView(pipeline) {
  if (pipeline?.status !== "NEEDS_FIX") return null;
  const problems = (parseJson(pipeline.needs_fix)?.problems || []).slice(0, 20).map((p) => ({
    location: `${maskIdentifiers(p.file || "file")}${p.line ? ` line ${p.line}` : ""}`,
    error: maskIdentifiers(p.error || "").slice(0, 400), hint: maskIdentifiers(p.hint || "").slice(0, 300), kind: p.kind || null,
  }));
  return { problems, summary: maskIdentifiers(pipeline.failure_reason || "").slice(0, 300), instruction: "Fix the file and push again. The next push runs the pipeline again and continues to DAST and Promote when your files are valid." };
}

// Which files the run used: the repository's own ("existing") or generated ones.
export function fileSourcesView(pipeline, deployment) {
  const f = parseJson(pipeline?.file_sources) || {};
  const pick = (v) => (["existing", "generated", "none"].includes(v) ? v : null);
  return [
    { file: "Dockerfile", source: pick(f.dockerfile) || pick(deployment?.dockerfile_source) },
    { file: "Kubernetes manifests", source: pick(f.manifests) || pick(deployment?.manifest_source) },
    { file: "Terraform", source: pick(f.terraform) },
  ].filter((x) => x.source);
}

const LABELS = {
  PROMOTED: "Passed",
  ALREADY_PROMOTED: "Passed",
  FAILED: "Failed",
  APPROVAL_REQUIRED: "Approval required",
  NEEDS_REVIEW: "Needs review",
  SKIPPED: "Skipped",
  NOT_RUN: "Skipped",
};

function parse(result) {
  if (!result) return null;
  if (typeof result === "string") {
    try { return JSON.parse(result); } catch { return null; }
  }
  return typeof result === "object" ? result : null;
}

export function pipelineStageList(pipeline) {
  return parse(pipeline?.promote_result) ? [...BASE_STAGES, "Promote"] : BASE_STAGES;
}

// Identifiers that should not be shown on the page (stage reasons come from the backend and can name the
// approved AWS account, registry or cluster). Masked before truncation so a cut can never leave half a value.
const MASKS = [
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, "<access-key>"],
  // AWS hostnames that name a resource (EKS endpoint, load balancer, database, cache). Plain service endpoints and
  // the ECR registry name (its account ID is masked by the next rule) stay readable.
  [/\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.amazonaws\.com\b/gi, (h) => (/\.dkr\.ecr\./i.test(h) || !/(^|\.)(eks|elb|rds|elasticache|es|cache)(\.|$)/i.test(h.replace(/\.amazonaws\.com$/i, ""))) ? h : "<aws-host>"],
  [/\b\d{12}(?=\.dkr\.ecr\.)/g, "<account-id>"],
  [/(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)\d{12}(?=:)/gi, "$1<account-id>"],
  [/(?<![A-Za-z0-9.])\d{12}(?![A-Za-z0-9.])/g, "<account-id>"],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "<email>"],
];
export function maskIdentifiers(text) {
  return MASKS.reduce((s, [re, to]) => s.replace(re, to), String(text ?? ""));
}

// What the Promote node shows: status label, the stage's reason, the image tag (short commit) and the plan summary
// when infrastructure approval is required.
export function promoteStageView(result) {
  const r = parse(result);
  if (!r) return null;
  const plan = r.plan && Array.isArray(r.plan.resources)
    ? `Plan ${String(r.plan.hash || "").slice(0, 12)}: ${r.plan.resources.length} resources (allowlist ${maskIdentifiers(r.plan.allowlist || "?")})`
    : null;
  return {
    status: LABELS[r.status] || "Pending",
    raw: String(r.status || ""),
    detail: maskIdentifiers(r.reason || "").slice(0, 200),
    tag: r.tag ? String(r.tag).slice(0, 12) : null,
    plan,
    approvedBy: r.approvedBy ? maskIdentifiers(r.approvedBy).slice(0, 100) : null,
    rolledBack: r.rolledBack === true,
  };
}
