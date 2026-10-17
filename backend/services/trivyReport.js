/** Trivy omits Results when no supported files are detected. */
function parseTrivyReport(raw, label = "Trivy scan") {
  let report;
  try {
    report = JSON.parse(String(raw || ""));
  } catch {
    throw new Error(`${label} returned an invalid report`);
  }
  if (!report || report.SchemaVersion !== 2 ||
      (report.Results !== undefined && !Array.isArray(report.Results))) {
    throw new Error(`${label} returned an invalid report`);
  }
  return report;
}

module.exports = { parseTrivyReport };
