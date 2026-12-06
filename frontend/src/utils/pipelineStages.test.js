import test from "node:test";
import assert from "node:assert/strict";
import { BASE_STAGES, pipelineStageList, promoteStageView, maskIdentifiers, promoteReason } from "./pipelineStages.js";

test("Promote appears only when the execution has a promote result", () => {
  assert.deepEqual(pipelineStageList({ stages_completed: "SAST, Dependency" }), BASE_STAGES);
  assert.deepEqual(pipelineStageList({ promote_result: null }), BASE_STAGES);
  assert.deepEqual(pipelineStageList({ promote_result: { status: "SKIPPED" } }), [...BASE_STAGES, "Promote"]);
  assert.deepEqual(pipelineStageList({ promote_result: "not json" }), BASE_STAGES);
});

test("Promote node labels every stage outcome", () => {
  const cases = { PROMOTED: "Passed", ALREADY_PROMOTED: "Passed", FAILED: "Failed", APPROVAL_REQUIRED: "Approval required", NEEDS_REVIEW: "Needs review", SKIPPED: "Skipped", NOT_RUN: "Skipped", WEIRD: "Pending" };
  for (const [status, label] of Object.entries(cases)) assert.equal(promoteStageView({ status }).status, label);
  const v = promoteStageView(JSON.stringify({ status: "APPROVAL_REQUIRED", reason: "infrastructure approval required", tag: "a".repeat(40), plan: { hash: "f".repeat(64), allowlist: "ACCEPTED", resources: [{}, {}, {}] } }));
  assert.equal(v.detail, "Waiting for infrastructure approval");
  assert.equal(v.tag, "aaaaaaaaaaaa");
  assert.equal(v.plan, "Plan ffffffffffff: 3 resources (allowlist ACCEPTED)");
  assert.equal(promoteStageView(null), null);
});

test("Promote node masks the AWS account ID and similar identifiers", () => {
  // the exact reason the stage produced in the e2e run (execution 113)
  const reason = "target unavailable: PROMOTE_KUBE_CONTEXT not set; PROMOTE_AWS_ACCOUNT must be the approved account 229032674007; PROMOTE_AWS_REGION must be ap-south-1; PROMOTE_REGISTRY must be the ECR registry of that account and region";
  const v = promoteStageView({ status: "SKIPPED", reason, approvedBy: "ops@example.org" });
  assert.equal(v.status, "Skipped");
  assert.doesNotMatch(v.detail, /\d{12}/);
  assert.equal(v.detail, "Skipped: promotion to EKS is not configured on this server");
  assert.doesNotMatch(v.detail, /PROMOTE_|account/, "no environment variable names, no account");
  assert.equal(v.approvedBy, "<email>");
  const cases = {
    "push to 229032674007.dkr.ecr.ap-south-1.amazonaws.com/cloudsentinel/p-9101-app failed": "push to <account-id>.dkr.ecr.ap-south-1.amazonaws.com/cloudsentinel/p-9101-app failed",
    "role arn:aws:iam::229032674007:role/cloudsentinel-p9101-app-irsa denied": "role arn:aws:iam::<account-id>:role/cloudsentinel-p9101-app-irsa denied",
    "endpoint ABCDEF0123456789ABCDEF0123456789.gr7.ap-south-1.eks.amazonaws.com unreachable": "endpoint <aws-host> unreachable",
    "lb a3c86b0000-1234567890.elb.ap-south-1.amazonaws.com pending": "lb <aws-host> pending",
    "db cloudsentinel-p9102-db.abc123xyz.ap-south-1.rds.amazonaws.com": "db <aws-host>",
    "key AKIAIOSFODNN7EXAMPLE leaked": "key <access-key> leaked",
  };
  for (const [input, want] of Object.entries(cases)) assert.equal(maskIdentifiers(input), want, input);
  // not identifiers: hashes, commit tags, timestamps, region names and short numbers stay as they are
  for (const keep of ["Plan ffffffffffff: 3 resources", "tag 14320fce1234", "1795633687591 ms", "ap-south-1", "execution 113", "sha256:" + "a".repeat(64), "sha256:ab123456789012cd" + "e".repeat(48)]) assert.equal(maskIdentifiers(keep), keep);
});

// Visible flow SAST -> Dependency -> IaC -> DAST -> Promote; the Minikube test deploy is shown inside DAST.
import { passedStages, visibleCompletedStages, testEnvironmentView, needsFixView, fileSourcesView } from "./pipelineStages.js";
test("no Deploy stage in the visible flow", () => {
  assert.deepEqual(BASE_STAGES, ["SAST", "Dependency", "IaC", "DAST"]);
  assert.deepEqual(pipelineStageList({ promote_result: { status: "PROMOTED" } }), ["SAST", "Dependency", "IaC", "DAST", "Promote"]);
  assert.deepEqual(visibleCompletedStages("SAST, Dependency, IaC, Deploy, DAST, Promote"), ["SAST", "Dependency", "IaC", "DAST", "Promote"]);
  assert.deepEqual(visibleCompletedStages(null), []);
});
test("DAST card: test environment ready (with staging URL), failed, needs fix, starting", () => {
  const ok = testEnvironmentView({ id: 5, stages_completed: "SAST, Dependency, IaC, Deploy", status: "RUNNING" }, { pipeline_execution_id: 5, status: "SUCCESS", staging_url: "http://192.168.49.2:30123" });
  assert.deepEqual(ok, { status: "ready", label: "Test environment: ready", stagingUrl: "http://192.168.49.2:30123" });
  assert.equal(testEnvironmentView({ id: 6, stages_completed: "SAST, Dependency, IaC", status: "ERROR", failure_reason: "Test environment for DAST failed: rollout" }, null).label, "Test environment: failed");
  assert.equal(testEnvironmentView({ id: 7, stages_completed: "SAST, Dependency, IaC", status: "NEEDS_FIX" }, null).status, "needs fix");
  assert.equal(testEnvironmentView({ id: 8, stages_completed: "SAST, Dependency, IaC", status: "RUNNING" }, null).status, "starting");
  assert.equal(testEnvironmentView({ id: 9, stages_completed: "SAST, Dependency, IaC, Deploy", status: "COMPLETED" }, { pipeline_execution_id: 3, status: "SUCCESS", staging_url: "http://old" }).stagingUrl, null, "another run's staging URL is not shown");
});
test("NEEDS FIX view: location, exact error, hint, instruction; identifiers masked", () => {
  assert.equal(needsFixView({ status: "COMPLETED" }), null);
  const v = needsFixView({ status: "NEEDS_FIX", failure_reason: "Needs fix: 1 problem", needs_fix: JSON.stringify({ problems: [{ file: "k8s/deployment.yaml", line: 17, error: "yaml: line 17: did not find expected '-' indicator (owner a@b.io)", hint: "Check the indentation" }] }) });
  assert.deepEqual(v.problems[0], { location: "k8s/deployment.yaml line 17", error: "yaml: line 17: did not find expected '-' indicator (owner <email>)", hint: "Check the indentation", kind: null });
  assert.match(v.instruction, /^Fix the file and push again\./);
  assert.deepEqual(needsFixView({ status: "NEEDS_FIX", failure_reason: "Needs fix" }).problems, []);
});
test("files used: run record first, deployment record as fallback", () => {
  assert.deepEqual(fileSourcesView({ file_sources: { dockerfile: "existing", manifests: "generated", terraform: "none" } }, null).map((r) => `${r.file}:${r.source}`), ["Dockerfile:existing", "Kubernetes manifests:generated", "Terraform:none"]);
  assert.deepEqual(fileSourcesView({}, { dockerfile_source: "generated", manifest_source: "existing" }).map((r) => r.source), ["generated", "existing"]);
  assert.deepEqual(fileSourcesView({ file_sources: { dockerfile: "<script>" } }, null), []);
});

test("Promote card reason: one short plain sentence, never an environment variable name, never cut off", () => {
  const cases = [
    ["SKIPPED", "shared EKS environment not running", "Skipped: shared EKS environment not running"],
    ["SKIPPED", "target unavailable: cluster not reachable (shared EKS environment not running)", "Skipped: shared EKS environment not running"],
    ["NOT_RUN", "earlier stage did not pass: DAST (test environment), IaC", "Not run: an earlier stage did not pass (DAST (test environment), IaC)"],
    ["FAILED", "admission dry run refused the manifests: Error from server: admission webhook denied", "Failed: cluster policies (Kyverno) refused the manifests"],
    ["FAILED", "rollout failed; rollback done", "Failed: rollout failed; the previous version was restored"],
    ["ALREADY_PROMOTED", "this commit is already promoted and healthy; nothing changed", "Already live: this commit is deployed and healthy"],
    ["PROMOTED", "x", "Promoted: image abc123def456 is live on EKS"],
    ["FAILED", "something new happened with PROMOTE_AWS_PROFILE=xyz", "Failed: see the run report for details"],
  ];
  for (const [status, reason, expected] of cases) {
    const out = promoteReason(status, reason, "abc123def4567890");
    assert.equal(out, expected);
    assert.doesNotMatch(out, /[A-Z][A-Z0-9]*_[A-Z0-9_]+/);
    assert.ok(!out.endsWith("…") && out.length < 120);
  }
});

// A static stage is recorded as completed before its gate is evaluated; a run stopped by the gate must not list it as passed.
test("passedStages: the static stage whose gate stopped the run is not listed as passed", () => {
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST" }), []);
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST, Dependency" }), ["SAST"]);
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST, Dependency, IaC" }), ["SAST", "Dependency"]);
});

test("passedStages: runs that passed, are running or failed after the static stages keep their list", () => {
  assert.deepEqual(passedStages({ status: "COMPLETED", stages_completed: "SAST, Dependency, IaC, Deploy, DAST" }), ["SAST", "Dependency", "IaC", "DAST"]);
  assert.deepEqual(passedStages({ status: "RUNNING", stages_completed: "SAST" }), ["SAST"]);
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST, Dependency, IaC, Deploy, DAST, Promote" }), ["SAST", "Dependency", "IaC", "DAST", "Promote"]);
  assert.deepEqual(passedStages({ status: "ERROR", stages_completed: "SAST, Dependency, IaC" }), ["SAST", "Dependency", "IaC"]);
  assert.deepEqual(passedStages(null), []);
});

test("passedStages: a run stopped by the DAST gate does not list DAST as passed", () => {
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST, Dependency, IaC, Deploy, DAST" }), ["SAST", "Dependency", "IaC"]);
  assert.deepEqual(passedStages({ status: "COMPLETED", stages_completed: "SAST, Dependency, IaC, Deploy, DAST" }), ["SAST", "Dependency", "IaC", "DAST"]);
  assert.deepEqual(passedStages({ status: "STAGE_FAILED", stages_completed: "SAST, Dependency, IaC, Deploy, DAST, Promote" }), ["SAST", "Dependency", "IaC", "DAST", "Promote"]);
});

