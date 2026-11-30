import test from "node:test";
import assert from "node:assert/strict";
import { getExecutionResultsLink, executionResultsApi, executionScanData, imageScanView } from "./executionScan.js";

test("links scanner results to the same project and execution", () => {
  for (const name of ["SAST", "Dependency / SBOM", "IaC", "Container image", "DAST"]) {
    const url = new URL(getExecutionResultsLink(name, 8, 17), "http://localhost");
    assert.equal(url.searchParams.get("projectId"), "8");
    assert.equal(url.searchParams.get("executionId"), "17");
  }
  assert.equal(getExecutionResultsLink("IaC", 8, 17), "/iac?projectId=8&executionId=17");
});

test("historical result links read saved evidence instead of newer scan results", async () => {
  const calls = [];
  const scan = { id: 3, status: "COMPLETED", total_findings: 1 };
  const finding = { config_file: "main.tf", severity: "HIGH", misconfig_id: "AVD-1" };
  const api = { get: async url => { calls.push(url); return { data: { scans: { iac: scan }, findings: { iac: [finding] } } }; } };
  const response = await executionResultsApi(api, 8, 17).get("/iac/8");
  assert.deepEqual(calls, ["/reports/projects/8/executions/17"]);
  assert.deepEqual(response.data.findings, [{ ...finding, duplicate_count: 1 }]);
  assert.deepEqual(response.data.summary, { total: 1, critical: 0, high: 1, medium: 0, low: 0, unknown: 0, rawRecords: 1 });
  assert.equal(response.data.latestScan.id, 3);
  assert.equal(executionResultsApi(api, 8, null), api);
});

test("completed empty IaC scans remain distinct from missing scans", () => {
  assert.equal(executionScanData({ scans: { iac: { status: "COMPLETED" } } }, "iac").latestScan.status, "COMPLETED");
  assert.equal(executionScanData({}, "iac").latestScan, null);
});

test("Container image section links to the execution-bound image results view", () => {
  assert.equal(getExecutionResultsLink("Container image", 8, 17), "/projects/8/image?projectId=8&executionId=17");
  const v = imageScanView({ scans: { image: { status: "COMPLETED", image_tag: "cloudsentinel-p-8:17" } }, findings: { image: [{ severity: "HIGH", fixed_version: "1.2" }, { severity: "LOW", fixed_version: "" }] }, gateRules: { rules: [{ stage: "Container image", blocks: "blocks CRITICAL always; HIGH when a fix is available" }] }, stages: [{ stage: "Container image", result: "PASSED" }] });
  assert.deepEqual(v.bySeverity, { HIGH: 1, LOW: 1 }); assert.equal(v.fixable, 1); assert.equal(v.result, "PASSED");
  assert.equal(v.imageTag, "cloudsentinel-p-8:17"); assert.match(v.rule.blocks, /HIGH when a fix/);
  assert.equal(imageScanView({}).scan, null);
});

test("historical Dependency and IaC rows are de-duplicated and the totals match the rows", () => {
  const dup = { cve_id: "CVE-1", pkg_name: "lodash", pkg_version: "4.17.20", severity: "HIGH" };
  const dep = executionScanData({ scans: { dependency: { id: 5, status: "COMPLETED" } }, findings: { dependency: [dup, { ...dup, severity: "CRITICAL" }, { ...dup, cve_id: "CVE-2", severity: "LOW" }] } }, "dependency");
  assert.equal(dep.vulnerable.length, 2);
  assert.deepEqual([dep.summary.total, dep.summary.critical, dep.summary.low, dep.summary.rawRecords], [2, 1, 1, 3]);
  assert.equal(dep.vulnerable.find((v) => v.cve_id === "CVE-1").duplicate_count, 2);
  const row = { misconfig_id: "DS002", config_file: "Dockerfile", start_line: 1, severity: "HIGH" };
  const iac = executionScanData({ scans: { iac: { id: 6, status: "COMPLETED" } }, findings: { iac: [row, row, { ...row, start_line: 9 }] } }, "iac");
  assert.deepEqual([iac.findings.length, iac.summary.total, iac.summary.high, iac.summary.rawRecords], [2, 2, 2, 3]);
});
