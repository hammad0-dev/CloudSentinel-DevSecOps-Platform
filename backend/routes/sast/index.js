"use strict";

const express = require("express");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const pool = require("../../db");
const auth = require("../../middleware/auth");
const { resolvePipelineExecutionId } = require("../../services/pipelineExecutionContext");
const {
  severityOrder,
  sonarBaseUrl,
  assertSonarReachable,
  sonarAuthAxiosConfig,
  SONAR_INDEX_MAX_WAIT_MS,
  SONAR_INDEX_POLL_MS,
  continueOnBuildFailure,
  allowEmptySonarIndex,
  parseSastProjectId,
  sanitizeScanError,
  isGradleProjectLayout,
  coerceIssueRow,
  wait,
  shouldKeepClone,
} = require("./config");
const {
  resolveCloneUrl,
  useShallowGitClone,
  gitCloneAsync,
  buildJavaProjectIfPresent,
  buildGradleProjectIfPresent,
  stripSonarProjectPropertiesFromClone,
  detectedGitBranch,
  runSonarScannerAsync,
} = require("./pipeline");
const { projectSnapshot } = require("./compliance");
const { fetchSonarMetrics } = require("./metrics");
const { persistSastEvidence } = require("../../services/sastEvidence");

const router = express.Router();
const latestCompletedSastResultsQuery = (columns) => `
  WITH latest AS (
    SELECT id, sast_details_linked
    FROM scan_history
    WHERE project_id = $1 AND scan_type = 'SAST' AND status = 'COMPLETED'
    ORDER BY completed_at DESC NULLS LAST, id DESC
    LIMIT 1
  )
  SELECT ${columns}
  FROM scan_results sr
  JOIN latest latest_scan ON true
  WHERE sr.project_id = $1
    AND (
      (latest_scan.sast_details_linked = TRUE AND sr.scan_history_id = latest_scan.id)
      OR (latest_scan.sast_details_linked = FALSE AND sr.scan_history_id IS NULL)
    )
`;
// SonarQube metrics are fetched only when the legacy engine is selected explicitly (SAST_ENGINE=sonar).
function sonarMetricsEnabled() {
  try { return require("../../services/ml/engines").sastEngine() === "sonar"; } catch { return false; }
}

// Engine of the latest SAST scan, for display. Stored values are never rewritten: rows from before
// migration 023 / before scan_engine was stamped have NULL and were produced by SonarQube.
async function latestSastEngine(projectId) {
  try {
    const r = await pool.query(
      "SELECT scan_engine, tool_provenance->'model' AS model FROM scan_history WHERE project_id = $1 AND scan_type = 'SAST' ORDER BY started_at DESC LIMIT 1",
      [projectId]
    );
    const row = r.rows[0];
    if (!row) return null;
    const name = row.scan_engine || "sonar";
    const model = row.model && typeof row.model === "object" ? { name: row.model.name ?? null, version: row.model.version ?? null, sha256: row.model.sha256 ?? null } : null;
    return { name, legacy: name !== "ml", model };
  } catch {
    return null; // e.g. migration 023 not applied; the page still loads
  }
}

const hasUsableProjectToken = (token) =>
  typeof token === "string" &&
  token.trim() &&
  !token.includes("your_github_pat_token_here") &&
  !token.trim().startsWith("ghp_your_");

router.post("/scan/:projectId", auth, async (req, res) => {
  const rawParam = req.params.projectId;
  const pid = parseSastProjectId(rawParam);
  if (pid == null) return res.status(400).json({ error: "Invalid project id" });

  const cloneRoot = path.resolve(process.env.CLONE_DIR || "/tmp/cloudsentinel-scans");
  let cloneTarget = path.join(cloneRoot, String(pid));
  let commissioningCheckout = null;
  let commissioning = req.user?.commissioningStaticStage === true;
  let scanHistoryId = null;
  let failureExecutionId = null;
  const continueAfterCompileFailure = continueOnBuildFailure();

  try {
    // SAST_ENGINE=ml (default: ml-sast, fails closed, no fallback) | sonar (legacy, benchmark only)
    const engine = require("../../services/ml/engines").sastEngine();
    const projectRes = await pool.query("SELECT * FROM projects WHERE id = $1 AND user_id = $2", [pid, req.user.id]);
    if (!projectRes.rows.length) return res.status(404).json({ error: "Project not found" });

    const pipelineExecutionId = await resolvePipelineExecutionId(pool, req.user, pid);
    failureExecutionId = pipelineExecutionId;
    const commissioningContext = {projectId:pid,executionId:pipelineExecutionId,userId:req.user.id};
    commissioning = require("../../services/commissioningCheckout").required(req.user,commissioningContext);

    const [runningSastRes, runningDepRes] = await Promise.all([
      pool.query(
        "SELECT id FROM scan_history WHERE project_id = $1 AND scan_type = 'SAST' AND status = 'RUNNING' LIMIT 1",
        [pid]
      ),
      pool.query(
        "SELECT id FROM dependency_scans WHERE project_id = $1 AND status = 'RUNNING' LIMIT 1",
        [pid]
      ),
    ]);
    if (runningSastRes.rows.length || runningDepRes.rows.length) {
      return res.status(409).json({
        error: "A scan is already running for this project. Please wait for it to complete.",
      });
    }

    const project = projectRes.rows[0];
    const isPrivateRepo =
      typeof project.is_private === "boolean"
        ? project.is_private
        : String(project.is_private || "").trim().toLowerCase() === "true";
    if (isPrivateRepo && !hasUsableProjectToken(project.github_token)) {
      return res.status(400).json({
        error: "Private repository scan requires a valid project GitHub token.",
      });
    }
    const cloneUrl = resolveCloneUrl(project);
    if (!String(cloneUrl || "").trim()) {
      return res.status(400).json({ error: "Project has no repository URL configured" });
    }

    const runRow = await pool.query(
      // scan_engine names the engine on the stored record (migration 023); ML scans add the model provenance.
      "INSERT INTO scan_history (project_id, pipeline_execution_id, scan_type, status, started_at, scan_engine) VALUES ($1, $2, 'SAST', 'RUNNING', NOW(), $3) RETURNING id",
      [pid, pipelineExecutionId, engine]
    );
    scanHistoryId = runRow.rows[0]?.id;

    if (commissioning) {
      commissioningCheckout = require("../../services/commissioningCheckout").create(cloneRoot,commissioningContext);
      cloneTarget = commissioningCheckout.target;
    } else {
      if (!fs.existsSync(cloneRoot)) fs.mkdirSync(cloneRoot, { recursive: true });
      if (fs.existsSync(cloneTarget)) fs.rmSync(cloneTarget, { recursive: true, force: true });
    }

    if (engine === "sonar") await assertSonarReachable();

    const t0 = Date.now();
    const phase = (label) =>
      console.log(`[SAST project=${pid}] ${label} (+${Math.round((Date.now() - t0) / 1000)}s)`);

    await gitCloneAsync(cloneUrl, cloneTarget);
    const provenance=await require('../../services/stageProvenance').prepare(pool,{projectId:pid,executionId:pipelineExecutionId,userId:req.user.id},cloneTarget);
    phase(useShallowGitClone() ? "git clone finished (shallow)" : "git clone finished (full)");

    if (engine === "ml") {
      // Same scan_history row, scan_results persistence and failure path as SonarQube.
      const ml = await require("../../services/ml/mlSastScan").runMlSast({ pool, projectId: pid, scanHistoryId, cloneTarget, provenance, coerceIssueRow });
      phase(`ML SAST finished (${ml.tool}, ${ml.files} files)`);
      if (commissioningCheckout) commissioningCheckout.cleanup();
      else if (!commissioning && !shouldKeepClone() && fs.existsSync(cloneTarget)) fs.rmSync(cloneTarget, { recursive: true, force: true });
      return res.json({ success: true, total: ml.summary.total, summary: ml.summary, engine: "ml", tool: ml.tool });
    }

    const hasPom = fs.existsSync(path.join(cloneTarget, "pom.xml"));
    if (hasPom) {
      try {
        await buildJavaProjectIfPresent(cloneTarget);
        phase("Maven build finished");
      } catch (mvnErr) {
        if (!continueAfterCompileFailure) throw mvnErr;
        console.warn(
          `[SAST project=${pid}] Maven compile failed (continuing; set SAST_CONTINUE_ON_BUILD_FAILURE=false to fail scan):`,
          mvnErr?.message || mvnErr
        );
        phase("Maven compile failed (continuing without full artifacts)");
      }
    } else {
      phase("Maven skipped (no pom.xml)");
    }

    const gradleLayout = isGradleProjectLayout(cloneTarget);
    const ranGradle = await buildGradleProjectIfPresent(cloneTarget, {
      softFail: continueAfterCompileFailure,
    });
    if (ranGradle) phase("Gradle compiled (main sources)");
    else if (gradleLayout && continueAfterCompileFailure) {
      phase("Gradle did not emit bytecode (continuing with Sonar source analysis)");
    } else phase("Gradle skipped (no Gradle project)");

    stripSonarProjectPropertiesFromClone(cloneTarget);

    const sonarHost = sonarBaseUrl();
    const branchName = detectedGitBranch(cloneTarget);
    const scannerStartedAt=Date.now();
    await runSonarScannerAsync(pid, cloneTarget, sonarHost, branchName,provenance?.commit_sha);
    phase("sonar-scanner finished");

    const projectKey = `cloudsentinel_${pid}`;
    const deadline = Date.now() + SONAR_INDEX_MAX_WAIT_MS;
    let ncloc = 0;
    let files = 0;

    while (Date.now() < deadline) {
      try {
        const measuresRes = await axios.get(
          `${sonarHost}/api/measures/component?component=${encodeURIComponent(projectKey)}&metricKeys=ncloc,files`,
          sonarAuthAxiosConfig()
        );
        const measures = measuresRes.data?.component?.measures || [];
        ncloc = Number(measures.find((m) => m.metric === "ncloc")?.value || 0);
        files = Number(measures.find((m) => m.metric === "files")?.value || 0);
      } catch (e) {
        const msg =
          axios.isAxiosError(e) && e.response
            ? `Sonar HTTP ${e.response.status}: ${JSON.stringify(e.response.data || {}).slice(0, 200)}`
            : e?.message || String(e);
        console.warn("[SAST] waiting for Sonar measures:", msg);
      }
      if (ncloc > 0 && files > 0) break;
      await wait(SONAR_INDEX_POLL_MS);
    }

    if ((!ncloc || !files) && allowEmptySonarIndex()) {
      console.warn(
        `[SAST project=${pid}] Sonar still shows 0 ncloc/files after ${Math.round(
          SONAR_INDEX_MAX_WAIT_MS / 1000
        )}s; completing with issues API only (set SAST_ALLOW_EMPTY_SONAR_INDEX=false to fail). Project key: ${projectKey}`
      );
    } else if (!ncloc || !files) {
      throw new Error(
        `SonarQube still reports 0 indexed lines/files after waiting ${Math.round(
          SONAR_INDEX_MAX_WAIT_MS / 1000
        )}s (project "${projectKey}"). Confirm SONAR_TOKEN, Sonar CE health, language plugins ` +
          `or increase SAST_SONAR_INDEX_MAX_WAIT_MS / SAST_SONAR_INDEX_POLL_MS.`
      );
    }

    // Supported project filter plus complete, bounded inventory. Foreign rows
    // are rejected rather than discarded after a global search.
    const nativeReports=[];const evidenceGet=async(url,options)=>{if(!provenance?.artifact)return axios.get(url,options);const response=await axios.get(url,{...options,responseType:'text',transformResponse:[x=>x]});if(typeof response.data!=='string')throw Error('SONAR_RAW_RESPONSE_MISSING');const bytes=Buffer.from(response.data);const data=JSON.parse(response.data);nativeReports.push({kind:'sonar-api-response',bytes});return {...response,data};};
    const verifyAnalysis=()=>require('../../services/sonarAnalysisProvenance').verify({cwd:cloneTarget,host:sonarHost,projectKey,commit:provenance.commit_sha,startedAt:scannerStartedAt,get:evidenceGet,options:sonarAuthAxiosConfig()});
    const analysisId=provenance?.artifact?await verifyAnalysis():null;
    const issues = await require('../../services/sonarIssueEvidence').collect({
      get:evidenceGet,host:sonarHost,projectKey,options:sonarAuthAxiosConfig(),
    });

    const quality = await evidenceGet(`${sonarHost}/api/qualitygates/project_status?${analysisId?`analysisId=${encodeURIComponent(analysisId)}`:`projectKey=${encodeURIComponent(projectKey)}`}`,sonarAuthAxiosConfig());
    require('../../services/sastClassification').qualityGate(quality.data);
    const hotspots = await evidenceGet(`${sonarHost}/api/hotspots/search?projectKey=${encodeURIComponent(projectKey)}&ps=500`,sonarAuthAxiosConfig());
    if(!Array.isArray(hotspots.data?.hotspots)||!Number.isSafeInteger(hotspots.data?.paging?.total)||hotspots.data.paging.total!==hotspots.data.hotspots.length)throw Error('SAST_HOTSPOT_EVIDENCE_INCOMPLETE');
    for(const hotspot of hotspots.data.hotspots){
      if(typeof hotspot.component!=='string'||!hotspot.component.startsWith(projectKey+':'))throw Error('SAST_HOTSPOT_SCOPE_INVALID');
      issues.push({...hotspot,type:'SECURITY_HOTSPOT',severity:'INFO',rule:hotspot.ruleKey||'unknown'});
    }

    if(analysisId&&await verifyAnalysis()!==analysisId)throw Error('SONAR_ANALYSIS_CHANGED');
    // Details and completion are atomic: partial persistence is failed, never marked completed.
    const summary = await persistSastEvidence(pool, {
      projectId: pid,
      scanHistoryId,
      issues,
      coerceIssueRow,
    });

    if(provenance?.artifact){const version=(await axios.get(`${sonarHost}/api/server/version`,sonarAuthAxiosConfig())).data;if(typeof version!=='string'||!/^\d+\.\d+[\w.-]*$/.test(version))throw Error('SONAR_VERSION_UNVERIFIED');await require('../../services/stageProvenance').attest(pool,{projectId:pid,executionId:pipelineExecutionId,userId:req.user.id},'SAST',scanHistoryId,{commit:provenance.commit_sha,reports:nativeReports,reportHash:require('../../services/deploymentEligibility').digest({issues,quality:quality.data,analysisId}),tool:`SonarQube ${version}; ${await require('../../services/stageProvenance').toolVersion(process.env.SONAR_SCANNER_PATH||'sonar-scanner','SonarScanner')}`,sourceCoverageVerified:ncloc>0&&files>0,analysisId,qualityGate:quality.data.projectStatus.status});}
    if (commissioningCheckout) {
      commissioningCheckout.cleanup();
    } else if (!commissioning && !shouldKeepClone() && fs.existsSync(cloneTarget)) {
      fs.rmSync(cloneTarget, { recursive: true, force: true });
    }
    return res.json({ success: true, total: summary.total, summary });
  } catch (error) {
    const diagnostics = require("../../services/staticStageFailure");
    const message = diagnostics.sanitize(sanitizeScanError(error));
    try {
      const evidencePath = diagnostics.save({projectId:pid,scanId:scanHistoryId,executionId:failureExecutionId,message});
      console.error("[SAST] Failed:", message, "Evidence:", evidencePath);
    } catch (_) { console.error("[SAST] Failure evidence persistence failed:", message); }
    if (scanHistoryId != null) {
      try {
        await pool.query(
          `UPDATE scan_history SET status = 'FAILED', completed_at = NOW() WHERE id = $1`,
          [scanHistoryId]
        );
      } catch (dbErr) {
        console.error("[SAST] could not mark scan_history FAILED:", dbErr?.message || dbErr);
      }
    }
    try {
      if (commissioningCheckout) {
        commissioningCheckout.cleanup();
      } else if (!commissioning && !shouldKeepClone() && fs.existsSync(cloneTarget)) {
        fs.rmSync(cloneTarget, { recursive: true, force: true });
      }
    } catch (rmErr) {
      console.warn("[SAST] clone cleanup failed:", rmErr?.code || "CLEANUP_FAILED");
      if (commissioningCheckout && !res.headersSent) return res.status(500).json({error:"COMMISSIONING_CHECKOUT_CLEANUP_FAILED"});
    }
    if (!res.headersSent) {
      return res.status(500).json({ error: message });
    }
  }
});

router.get("/compliance/:projectId", auth, async (req, res) => {
  try {
    const data=await projectSnapshot(pool,req.user.id,{...req.query,project:req.params.projectId});
    const compliance=data.compliance;
    return res.json({...compliance,project:data.projects[0],summary:{totalIssues:data.total,
      sastFindings:data.bySource.find(x=>x.name==='SAST')?.value||0,
      dependencyFindings:data.bySource.find(x=>x.name==='DEPENDENCY')?.value||0,
      failedControls:compliance.overall.FAIL,passedControls:compliance.overall.PASS,
      complianceScore:compliance.overall.passRate,assessmentCoverage:compliance.overall.coverage,unmappedCount:compliance.unmapped}});
  } catch(error) {return res.status(error.status||500).json({error:error.status?error.message:'Failed to assemble compliance dashboard'});}
});

router.get("/report/:projectId", auth, async (req, res) => {
  try {
    const { projectId } = req.params;
    const projectRes = await pool.query(
      "SELECT id, name, repo_url, language, framework, created_at FROM projects WHERE id = $1 AND user_id = $2",
      [projectId, req.user.id]
    );
    if (!projectRes.rows.length) return res.status(404).json({ error: "Project not found" });

    const [issuesRes, scanRes, depRes] = await Promise.all([
      pool.query(
        latestCompletedSastResultsQuery("rule, severity, issue_type, hotspot_review, message, file_path, line_number, status, created_at") + " ORDER BY sr.created_at DESC",
        [projectId]
      ),
      pool.query(
        "SELECT id, scan_type, status, total_issues, critical, high, medium, low, started_at, completed_at FROM scan_history WHERE project_id = $1 ORDER BY started_at DESC LIMIT 10",
        [projectId]
      ),
      pool.query(
        "SELECT severity, pkg_name, pkg_version, cve_id, fixed_version, description FROM sbom_components WHERE project_id = $1 AND cve_id IS NOT NULL",
        [projectId]
      ),
    ]);
    const issues = issuesRes.rows;
    const dependencyFindings = depRes.rows;
    const compliance = (await projectSnapshot(pool,req.user.id,{...req.query,project:projectId})).compliance;
    const metrics = sonarMetricsEnabled() ? await fetchSonarMetrics(projectId).catch(() => null) : null;
    const depCritical = dependencyFindings.filter((i) => (i.severity || "").toUpperCase() === "CRITICAL").length;
    const depHigh = dependencyFindings.filter((i) => (i.severity || "").toUpperCase() === "HIGH").length;
    const depMediumOrLow = dependencyFindings.filter((i) =>
      ["MEDIUM", "LOW", "UNKNOWN"].includes((i.severity || "").toUpperCase())
    ).length;

    return res.json({
      generatedAt: new Date().toISOString(),
      project: projectRes.rows[0],
      metrics,
      totals: {
        issues: issues.length + dependencyFindings.length,
        sastFindings: issues.length,
        dependencyFindings: dependencyFindings.length,
        critical:
          issues.filter((i) => (i.severity || "").toUpperCase() === "CRITICAL").length + depCritical,
        high:
          issues.filter((i) => ["HIGH", "MAJOR"].includes((i.severity || "").toUpperCase())).length + depHigh,
        medium:
          issues.filter((i) => ["MEDIUM", "MINOR", "LOW"].includes((i.severity || "").toUpperCase())).length +
          depMediumOrLow,
      },
      compliance,
      scans: scanRes.rows,
      topFindings: issues.slice(0, 50),
      dependencyTopFindings: dependencyFindings.slice(0, 50),
    });
  } catch (error) {
    return res.status(500).json({ error: "Failed to generate security report" });
  }
});

router.get("/analytics/overview", auth, async (req, res) => {
  try {
    const projectsRes = await pool.query(
      "SELECT id, name, language, created_at FROM projects WHERE user_id = $1 ORDER BY created_at DESC",
      [req.user.id]
    );
    const projects = projectsRes.rows;
    if (!projects.length) {
      return res.json({
        totals: { projects: 0, critical: 0, high: 0, medium: 0, low: 0 },
        trend: [],
        topProjects: [],
      });
    }

    const ids = projects.map((p) => p.id);
    const scansRes = await pool.query(
      `SELECT project_id, status, critical, high, medium, low, started_at, completed_at
       FROM scan_history
       WHERE project_id = ANY($1::int[])`,
      [ids]
    );

    const latestByProject = new Map();
    scansRes.rows.forEach((s) => {
      const curr = latestByProject.get(s.project_id);
      const t = new Date(s.started_at).getTime();
      if (!curr || t > new Date(curr.started_at).getTime()) latestByProject.set(s.project_id, s);
    });

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    latestByProject.forEach((s) => {
      critical += Number(s.critical || 0);
      high += Number(s.high || 0);
      medium += Number(s.medium || 0);
      low += Number(s.low || 0);
    });

    const topProjects = projects
      .map((p) => ({ ...p, latest: latestByProject.get(p.id) || null }))
      .sort((a, b) => {
        const ac = Number(a.latest?.critical || 0);
        const bc = Number(b.latest?.critical || 0);
        if (bc !== ac) return bc - ac;
        const ah = Number(a.latest?.high || 0);
        const bh = Number(b.latest?.high || 0);
        return bh - ah;
      })
      .slice(0, 8);

    return res.json({
      totals: { projects: projects.length, critical, high, medium, low },
      topProjects,
    });
  } catch (error) {
    return res.status(500).json({ error: "Failed to load analytics overview" });
  }
});

router.get("/:projectId", auth, async (req, res) => {
  try {
    const { projectId } = req.params;
    const projectRes = await pool.query("SELECT id FROM projects WHERE id = $1 AND user_id = $2", [projectId, req.user.id]);
    if (!projectRes.rows.length) return res.status(404).json({ error: "Project not found" });

    const rows = await pool.query(
      latestCompletedSastResultsQuery("sr.*") + " ORDER BY sr.created_at DESC",
      [projectId]
    );
    const lastScanRes = await pool.query(
      "SELECT status, started_at, completed_at FROM scan_history WHERE project_id = $1 AND scan_type = 'SAST' ORDER BY started_at DESC LIMIT 1",
      [projectId]
    );
    const engine = await latestSastEngine(projectId);

    const summary = rows.rows.reduce(
      (acc, item) => {
        const sev = item.severity?.toUpperCase();
        // major = high, minor = medium + low (legacy names kept); medium findings were counted as info before.
        if (sev === "CRITICAL" || sev === "BLOCKER") acc.critical += 1;
        else if (sev === "MAJOR" || sev === "HIGH") { acc.major += 1; acc.high += 1; }
        else if (sev === "MEDIUM") { acc.minor += 1; acc.medium += 1; }
        else if (sev === "MINOR" || sev === "LOW") { acc.minor += 1; acc.low += 1; }
        else acc.info += 1;
        acc.total += 1;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0, major: 0, minor: 0, info: 0, total: 0 }
    );

    const vulnerabilities = rows.rows.sort((a, b) => {
      const pa = severityOrder[(a.severity || "INFO").toUpperCase()] || 99;
      const pb = severityOrder[(b.severity || "INFO").toUpperCase()] || 99;
      return pa - pb;
    });

    // SonarQube metrics exist only for the legacy engine; the default (ML) path never contacts SonarQube.
    let sonarMetrics = null;
    if (sonarMetricsEnabled()) {
      try {
        sonarMetrics = await fetchSonarMetrics(projectId);
      } catch {
        sonarMetrics = null;
      }
    }

    return res.json({
      summary,
      vulnerabilities,
      lastScan: lastScanRes.rows[0]?.completed_at || null,
      lastScanStatus: lastScanRes.rows[0]?.status || null,
      lastScanStartedAt: lastScanRes.rows[0]?.started_at || null,
      engine,
      sonarMetrics,
    });
  } catch (error) {
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

module.exports = router;
