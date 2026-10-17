const test = require("node:test");
const assert = require("node:assert/strict");
const { parseTrivyReport } = require("../services/trivyReport");

test("accepts Trivy reports with findings and legitimate empty scans", () => {
  for (const report of [
    { SchemaVersion: 2, Results: [{ Target: "requirements.txt", Vulnerabilities: [{ VulnerabilityID: "CVE-test" }] }] },
    { SchemaVersion: 2, Results: [] },
    { SchemaVersion: 2, ArtifactName: "static-site", ArtifactType: "filesystem" },
  ]) {
    assert.deepEqual(parseTrivyReport(JSON.stringify(report)), report);
  }
});

test("rejects scanner errors and malformed reports instead of reporting zero findings", () => {
  for (const raw of ["", "scanner failed", "null", "[]", "{}", '{"error":"database unavailable"}',
    '{"SchemaVersion":2,"Results":null}', '{"SchemaVersion":2,"Results":{}}']) {
    assert.throws(() => parseTrivyReport(raw, "Trivy IaC scan"), /Trivy IaC scan returned an invalid report/);
  }
});
