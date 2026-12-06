const axios = require("axios");
const jwt = require("jsonwebtoken");
const pool = require("../db");
const { deployProject } = require("./deployment");
const vulnerabilityGate = require("./vulnerabilityGate");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const telemetry = require("./pipelineTelemetry");
const runStage = telemetry.instrumentStage(runStageRaw);
const runDeployStage = telemetry.instrumentStage(runDeployStageRaw, () => "Deploy");
// Module 3: "Threat model" stage, before SAST. Informational: it never stops the pipeline. Analysis errors are stored
// as a SKIPPED threat model with the reason (services/threatModel/store.js run()); anything else is logged and the
// pipeline continues. THREAT_MODEL_STAGE=off disables it. It is not added to stages_completed (that list drives the
// gates, eligibility and promote); its status is read from threat_models.
const runThreatModelStage = telemetry.instrumentStage(async (executionId, projectId, userId) =>
  require("./threatModel/store").run(pool, { projectId, userId, executionId, trigger: "pipeline" }), () => "Threat model");
async function threatModelStage(executionId, projectId, userId) {
  if (String(process.env.THREAT_MODEL_STAGE || "").toLowerCase() === "off") return null;
  try {
    const result = await runThreatModelStage(executionId, projectId, userId);
    if (result?.status !== "COMPLETED") console.warn(`[orchestrator] Threat model stage ${String(result?.status || "skipped").toLowerCase()} for project ${projectId}: ${result?.error || "no result"}`);
    return result;
  } catch (err) {
    console.warn(`[orchestrator] Threat model stage skipped for project ${projectId}: ${String(err?.message || err).slice(0, 300)}`);
    return null;
  }
}
// After the last stage that ran (success or stop): CONFIRMED / MITIGATED / NOT_COVERED / PENDING from this run's findings.
async function updateThreatStatuses(executionId, projectId) {
  if (String(process.env.THREAT_MODEL_STAGE || "").toLowerCase() === "off") return;
  try { await require("./threatModel/store").updateStatuses(pool, projectId, executionId); }
  catch (err) { console.warn(`[orchestrator] Threat statuses not updated for execution ${executionId}: ${String(err?.message || err).slice(0, 300)}`); }
}

async function runStageRaw(executionId, projectId, userId, stageName, endpoint) {
  const commissioning = !!require('./activeDastCommissioning').selection({projectId,executionId,userId});
  const maxAttempts = commissioning ? 1 : 2;
  const token = jwt.sign({ id: userId, pipelineExecutionId: executionId, pipelineOrchestrator: true,
    ...(commissioning ? {commissioningStaticStage:true} : {}) }, process.env.JWT_SECRET, { expiresIn: "1h" });
  const headers = { Authorization: `Bearer ${token}` };

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await axios.post(
        `http://127.0.0.1:${process.env.PORT || 3000}/api/${endpoint}/scan/${projectId}`,
        {},
        { headers, timeout: 1_800_000 }
      );
      return res.data.summary || res.data;
    } catch (err) {
      const status = err.response?.status;
      const detail = require("./staticStageFailure").responseError(err);
      if (status === 409) throw new Error(`Stage ${stageName} failed: scan already running.`);
      console.error(`[orchestrator] Stage ${stageName} attempt ${attempt} failed for project ${projectId}:`, detail);
      if (attempt < maxAttempts) {
        console.log(`[orchestrator] Retrying ${stageName} in 60s...`);
        await sleep(60000);
      } else {
        throw new Error(`Stage ${stageName} failed after ${maxAttempts} attempts: ${detail}`);
      }
    }
  }
}

async function runDeployStageRaw(executionId, projectId, userId) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const result = await deployProject(projectId, userId, { executionId, attempt });
      return result;
    } catch (err) {
      console.error(`[orchestrator] Deploy attempt ${attempt} failed for project ${projectId}:`, err.message);
      if (err?.code === "IMAGE_SECURITY_GATE_BLOCKED" || err?.nonRetryable === true) {
        throw err;
      }
      if (attempt === 1) {
        console.log(`[orchestrator] Retrying Deploy in 60s...`);
        await sleep(60000);
      } else {
        throw new Error(`Test environment deploy failed after 2 attempts: ${err.message}`);
      }
    }
  }
}

async function checkCriticalFindings(projectId, executionId, stageName) {
  const table = { SAST: "scan_history", Dependency: "dependency_scans", IaC: "iac_scans" }[stageName];
  if (!table) return { evidenceFound: true, hasCritical: false, evidenceConsistent: true };
  if (stageName === "SAST") {
    const result = await pool.query(
      `SELECT sh.critical, sh.high, sh.medium, sh.low, sh.total_issues,
        COUNT(sr.id) FILTER (WHERE sr.issue_type = 'VULNERABILITY' AND UPPER(sr.severity) IN ('CRITICAL','BLOCKER'))::int AS security_critical,
        COUNT(sr.id) FILTER (WHERE sr.issue_type = 'VULNERABILITY' AND UPPER(sr.severity) IN ('MAJOR','HIGH'))::int AS security_high,
        COUNT(sr.id) FILTER (WHERE sr.issue_type = 'SECURITY_HOTSPOT' AND sr.hotspot_review NOT IN ('SAFE','FIXED'))::int AS hotspots_pending,
        COUNT(sr.id) FILTER (WHERE sr.issue_type IS NULL OR sr.issue_type NOT IN ('CODE_SMELL','BUG','VULNERABILITY','SECURITY_HOTSPOT'))::int AS unknown_types,
        COUNT(sr.id)::int AS persisted_total,
        COUNT(DISTINCT (sr.rule, sr.severity, sr.message, sr.file_path, sr.line_number)) FILTER (WHERE sr.id IS NOT NULL)::int AS distinct_total,
        COUNT(sr.id) FILTER (WHERE UPPER(sr.severity) IN ('CRITICAL','BLOCKER'))::int AS persisted_critical,
        COUNT(sr.id) FILTER (WHERE UPPER(sr.severity) IN ('MAJOR', 'HIGH'))::int AS persisted_high,
        COUNT(sr.id) FILTER (WHERE UPPER(sr.severity) IN ('MINOR', 'MEDIUM', 'LOW'))::int AS persisted_medium,
        COUNT(sr.id) FILTER (WHERE UPPER(sr.severity) NOT IN ('CRITICAL', 'BLOCKER', 'MAJOR', 'HIGH', 'MINOR', 'MEDIUM', 'LOW'))::int AS persisted_low
       FROM scan_history sh
       LEFT JOIN scan_results sr ON sr.project_id = sh.project_id AND sr.scan_history_id = sh.id
       WHERE sh.project_id = $1 AND sh.pipeline_execution_id = $2
         AND sh.status = 'COMPLETED' AND sh.sast_details_linked = TRUE
       GROUP BY sh.id ORDER BY sh.id DESC LIMIT 1`,
      [projectId, executionId]
    );
    if (!result.rows.length) return { evidenceFound: false, hasCritical: true, evidenceConsistent: false };
    const row = result.rows[0];
    const expected = [row.total_issues, row.critical, row.high, row.medium, row.low].map(Number);
    const actual = [row.persisted_total, row.persisted_critical, row.persisted_high, row.persisted_medium, row.persisted_low].map(Number);
    const counts = [row.total_issues,row.critical,row.high,row.medium,row.low,
      row.persisted_total,row.persisted_critical,row.persisted_high,row.persisted_medium,row.persisted_low,row.distinct_total];
    const evidenceConsistent = counts.every(value => value !== null && value !== undefined &&
      Number.isSafeInteger(Number(value)) && Number(value) >= 0) &&
      expected.every((value, index) => value === actual[index]) && actual[0] === Number(row.distinct_total) &&
      expected[0] === expected.slice(1).reduce((sum,value)=>sum+value,0);
    const security=require('./sastClassification').gate(row);
    return {evidenceFound:true,...security,evidenceConsistent:evidenceConsistent&&security.classificationVerified};
  }
  const result = await pool.query(`SELECT critical, id FROM ${table} WHERE project_id = $1 AND pipeline_execution_id = $2 AND status = 'COMPLETED' ORDER BY id DESC LIMIT 1`, [projectId, executionId]);
  if (!result.rows.length) return { evidenceFound: false, hasCritical: true, evidenceConsistent: false };
  if (stageName === "Dependency") return dependencyGate(projectId, result.rows[0]);
  // IaC: committed secrets (Trivy secret scan, routes/iac.js) are stored as CRITICAL findings with misconfig_id "secret:<rule>".
  const secrets = await pool.query("SELECT COUNT(*)::int AS n FROM iac_findings WHERE project_id = $1 AND scan_id = $2 AND misconfig_id LIKE 'secret:%'", [projectId, result.rows[0].id]);
  return { evidenceFound: true, hasCritical: Number(result.rows[0].critical || 0) > 0, evidenceConsistent: true, secrets: Number(secrets.rows[0]?.n || 0) };
}

// Dependency gate (SEC-4): evaluated from the persisted SBOM rows of this scan, so the decision matches the evidence.
// DEPENDENCY_GATE_SEVERITIES / DEPENDENCY_GATE_UNFIXED_SEVERITIES; an invalid value throws (fails closed).
async function dependencyGate(projectId, scan, db = pool) {
  const gatePolicy = vulnerabilityGate.policy("DEPENDENCY");
  const rows = await db.query(
    "SELECT severity, fixed_version, cve_id FROM sbom_components WHERE project_id = $1 AND scan_id = $2",
    [projectId, scan.id]
  );
  const gate = vulnerabilityGate.evaluate(rows.rows.filter(r => r.cve_id), gatePolicy);
  // The stored CRITICAL count must agree with the rows (a CRITICAL always counts when it is in the unfixed list).
  const storedCritical = Number(scan.critical || 0);
  const rowCritical = rows.rows.filter(r => String(r.severity || "").toUpperCase() === "CRITICAL").length;
  const evidenceConsistent = storedCritical === rowCritical;
  return { evidenceFound: true, evidenceConsistent, hasCritical: gate.blocked, gate,
    reason: gate.blocked ? `Dependency security gate: ${gate.reason} vulnerabilit${gate.total === 1 ? "y" : "ies"} (${vulnerabilityGate.describe(gatePolicy)}). Pipeline stopped.` : null };
}
// DAST gate of one execution (services/dastGate.js). { blocked, failureReason }. A gate that cannot be evaluated (invalid
// DAST_GATE settings, missing or inconsistent scan evidence) blocks, like the static gates.
async function checkDastGate(projectId, executionId, db = pool) {
  const dastGate = require("./dastGate");
  try {
    const gate = await dastGate.check(db, { projectId, executionId });
    if (!gate.applies) return { blocked: false, gate };
    if (!gate.evidenceFound || !gate.evidenceConsistent) {
      return { blocked: true, gate, failureReason: "Missing or inconsistent completed DAST evidence for this execution. Pipeline stopped." };
    }
    if (gate.blocked) {
      return { blocked: true, gate, failureReason: `DAST security gate blocked the run: ${gate.reason}. Pipeline stopped.`.slice(0, 900) };
    }
    return { blocked: false, gate };
  } catch (error) {
    return { blocked: true, failureReason: `DAST security gate could not be evaluated (${String(error.message || error).slice(0, 200)}). Pipeline stopped.` };
  }
}

async function runPipeline(executionId, projectId, userId, options = {}) {
  // No effects before the durable start fence. Started work is never replayed automatically.
  const provenanceMode=require('./pipelineProvenance').enabled();
  if(provenanceMode){
    if(!await require('./provenanceRecovery').admit(options.provenanceClaim,{executionId,projectId,userId}))return {status:'NOT_ADMITTED'};
  }
  let awaitingActiveAuthorization=false;
  let pipelineCompleted=false;
  try {
    if(!provenanceMode)await pool.query("UPDATE pipeline_executions SET status = 'RUNNING' WHERE id = $1", [executionId]);

    const stagesCompleted = [];

    // Phase 0: Threat model (Module 3), informational; never throws.
    await threatModelStage(executionId, projectId, userId);

    // Phase 1: Static analysis (fail-fast on CRITICAL)
    const staticStages = [
      { name: "SAST", endpoint: "sast" },
      { name: "Dependency", endpoint: "dependencies" },
      { name: "IaC", endpoint: "iac" },
    ];

    for (const stage of staticStages) {
      await runStage(executionId, projectId, userId, stage.name, stage.endpoint);
      stagesCompleted.push(stage.name);
      await pool.query(
        "UPDATE pipeline_executions SET stages_completed = $1 WHERE id = $2",
        [stagesCompleted.join(", "), executionId]
      );
      const gate = await checkCriticalFindings(projectId, executionId, stage.name);
      if (!gate.evidenceFound || !gate.evidenceConsistent || gate.hasCritical || gate.hasHigh || gate.requiresReview) {
        await pool.query(
          "UPDATE pipeline_executions SET status = 'STAGE_FAILED', failure_reason = $1, completed_at = NOW() WHERE id = $2",
          [!gate.evidenceFound || !gate.evidenceConsistent ? `Missing or inconsistent completed ${stage.name} evidence for this execution. Pipeline stopped.` : gate.requiresReview ? 'SAST security review required: unreviewed hotspot or unclassified finding. Pipeline stopped.' : gate.reason || (stage.name === 'IaC' && gate.secrets ? `Committed secret found in IaC stage (Trivy secret scan). Pipeline stopped.` : `${gate.hasCritical ? 'CRITICAL' : 'HIGH'} security vulnerability found in ${stage.name} stage. Pipeline stopped.`), executionId]
        );
        return;
      }
    }

    // Phase 2: Deploy to Kubernetes staging
    let deployResult;
    try {
      console.log(`[orchestrator] Starting Deploy stage for project ${projectId}`);
      deployResult = require('./activeDastCommissioning').selection({projectId,executionId,userId})
        ? await require('./commissioningFixtureStage').prepare(pool,{projectId,executionId,userId})
        : await runDeployStage(executionId, projectId, userId);
      stagesCompleted.push("Deploy");
      await pool.query(
        "UPDATE pipeline_executions SET stages_completed = $1 WHERE id = $2",
        [stagesCompleted.join(", "), executionId]
      );
      console.log(`[orchestrator] Deployed to staging: ${deployResult?.stagingUrl}`);
    } catch (deployErr) {
      // The user's own Dockerfile, manifests or Terraform failed validation (services/fileValidation.js): NEEDS_FIX,
      // not FAILED. The run stops before DAST and Promote; the next push runs again from the start.
      if (deployErr?.code === "NEEDS_FIX" && Array.isArray(deployErr.problems)) {
        const n = deployErr.problems.length;
        const where = deployErr.problems.slice(0, 3).map(p => `${p.file}${p.line ? ` line ${p.line}` : ""}`).join(", ");
        await pool.query(
          "UPDATE pipeline_executions SET status = 'NEEDS_FIX', failure_reason = $1, completed_at = NOW() WHERE id = $2",
          [`Needs fix: ${n} problem${n === 1 ? "" : "s"} in your files (${where}). Fix the file and push again.`, executionId]
        );
        await pool.query("UPDATE pipeline_executions SET needs_fix = $1 WHERE id = $2", [JSON.stringify({ problems: deployErr.problems, detectedAt: new Date().toISOString() }), executionId])
          .catch(e => console.warn(`[orchestrator] NEEDS_FIX details not stored (apply migration 030): ${e.message}`));
        return;
      }
      await pool.query(
        "UPDATE pipeline_executions SET status = 'ERROR', failure_reason = $1, completed_at = NOW() WHERE id = $2",
        [`Test environment for DAST failed: ${deployErr.message}`, executionId]
      );
      return;
    }

    // Phase 3: DAST against live staging URL
    const targetUrl = deployResult?.stagingUrl;

    if (targetUrl && targetUrl.trim() !== "" && targetUrl !== "http://minikube-url-unavailable") {
      if(!deployResult.fixtureOnly)await runStage(executionId, projectId, userId, "DAST", "dast");
      else await require('./commissioningFixtureStage').verify(pool,{projectId,executionId,userId});
      stagesCompleted.push("DAST");
      await pool.query(
        "UPDATE pipeline_executions SET stages_completed = $1 WHERE id = $2",
        [stagesCompleted.join(", "), executionId]
      );
      // DAST security gate (services/dastGate.js): confirmed active findings at HIGH/CRITICAL stop the run before Promote.
      // Like the static stages, DAST is recorded as completed (the scan ran) and the run is STAGE_FAILED with its reason.
      if (!deployResult.fixtureOnly) {
        const dastGate = await checkDastGate(projectId, executionId);
        if (dastGate.blocked) {
          await pool.query(
            "UPDATE pipeline_executions SET status = 'STAGE_FAILED', failure_reason = $1, completed_at = NOW() WHERE id = $2",
            [dastGate.failureReason, executionId]
          );
          return;
        }
      }
    } else {
      console.warn(`[orchestrator] Skipping DAST — no valid staging URL for project ${projectId}`);
    }

    if(deployResult?.fixtureOnly){
      await require('./commissioningPhases').pause(pool,{projectId,executionId,userId});
      awaitingActiveAuthorization=true;
      return; // Persisted pause: no waitForGrant, consumption or Active job.
    }
    // Explicitly opt-in, execution-bound Active DAST. Never retries or falls
    // back to the staging URL/Project 17 when authorization is unavailable.
    if (process.env.DAST_ACTIVE_ENABLED === 'true') {
      const active = stagesCompleted.includes('DAST')
        ? await require('./module2ActiveDast').execute({pool,projectId,executionId,userId})
        : {status:'BLOCKED',scanMode:'ACTIVE',durationMs:0,reason:'ACTIVE_STAGING_DAST_GATE_BLOCKED'};
      await pool.query("INSERT INTO active_dast_executions (project_id,pipeline_execution_id,status,duration_ms,result) VALUES ($1,$2,$3,$4,$5)",[projectId,executionId,active.status,active.durationMs,JSON.stringify(active)]);
      stagesCompleted.push('Active DAST');
      await pool.query("UPDATE pipeline_executions SET stages_completed=$1 WHERE id=$2",[stagesCompleted.join(', '),executionId]);
      if (!['COMPLETED_WITH_FINDINGS','COMPLETED_NO_FINDINGS'].includes(active.status)) {
        await pool.query("UPDATE pipeline_executions SET status='STAGE_FAILED', failure_reason=$1, completed_at=NOW() WHERE id=$2",[`Active DAST ${active.status}: ${active.reason||'cleanup failed'}`,executionId]);
        return;
      }
    }

    // Phase 4: Promote to EKS (services/promoteStage.js). Only reached when every earlier stage passed; the stage
    // re-checks that itself. promote_target=none (default) returns null: no record, behaviour unchanged.
    // Approval required / needs review / skipped (target unavailable) do not change the pipeline result.
    const promoted = await require('./promoteStage').runForPipeline({ pool, projectId, executionId, userId, stagesCompleted: [...stagesCompleted], deployResult });
    if (promoted && ['PROMOTED', 'ALREADY_PROMOTED', 'FAILED'].includes(promoted.status)) {
      stagesCompleted.push('Promote');
      await pool.query("UPDATE pipeline_executions SET stages_completed=$1 WHERE id=$2", [stagesCompleted.join(', '), executionId]);
      if (promoted.status === 'FAILED') {
        await pool.query("UPDATE pipeline_executions SET status='STAGE_FAILED', failure_reason=$1, completed_at=NOW() WHERE id=$2", [`Promote to EKS failed: ${promoted.reason}`, executionId]);
        return;
      }
    }

    await pool.query(
      "UPDATE pipeline_executions SET status = 'COMPLETED', completed_at = NOW() WHERE id = $1",
      [executionId]
    );
    pipelineCompleted=true;

  } catch (error) {
    console.error(`[orchestrator] Pipeline ${executionId} error:`, error);
    await pool.query(
      "UPDATE pipeline_executions SET status = 'ERROR', failure_reason = $1, completed_at = NOW() WHERE id = $2",
      [error.message || "Unknown internal error", executionId]
    );
  } finally {
    const context={projectId,executionId,userId};
    if(!awaitingActiveAuthorization&&(require('./commissioningFixtureStage').has(context)||require('./activeOperatorEnrollment').scopeFor(context,{includeExpired:true}))){
      let cleanupFailed=false;
      try{const cleanup=await require('./activeRuntimeRegistry').cancelPending(context);if(!cleanup.cleaned)throw Error('Commissioning cleanup incomplete');}
      catch(_){cleanupFailed=true;await pool.query("UPDATE pipeline_executions SET status='STAGE_FAILED',failure_reason='Active DAST CLEANUP_FAILED',completed_at=NOW() WHERE id=$1",[executionId]);}
      require('./commissioningFixtureStage').release(context);
      if(process.env.DAST_COMMISSIONING_SETUP_ENABLED==='true')await require('./commissioningPhases').failSetup(pool,context,cleanupFailed);
    }
    if(!awaitingActiveAuthorization)await updateThreatStatuses(executionId,projectId);
    if(pipelineCompleted){
      try{await require('./deploymentEligibility').record(pool,{projectId,executionId,userId});}
      catch(_){console.error('[deployment-eligibility] Evidence persistence unavailable; no deployment authorized');}
    }
    // Auto-deploy emails after every run (services/autoDeploy). AUTO_DEPLOY_ENABLED unset/false: nothing happens.
    if(!awaitingActiveAuthorization&&require('./autoDeploy/config').config().enabled){
      require('./autoDeploy').instance().onPipelineFinished({projectId,executionId}).catch(()=>console.error('[auto-deploy] pipeline notification failed'));
    } else if(!awaitingActiveAuthorization){
      // NEEDS_FIX is emailed to the owner even with auto deploy off (services/fileValidation.js).
      require('./autoDeploy').instance().notifyNeedsFix({projectId,executionId}).catch(()=>console.error('[needs-fix] owner notification failed'));
    }
  }
}
async function resumeActive(executionId,projectId,userId){
 const context={projectId,executionId,userId};await require('./commissioningPhases').assertActive(pool,context);
 const result=await require('./module2ActiveDast').execute({pool,...context});
 try{
  // Late completion may be recorded as a failure, never as authorized success.
  require('./commissioningBudget').fenceResult(result);
  await pool.query('INSERT INTO active_dast_executions (project_id,pipeline_execution_id,status,duration_ms,result) VALUES ($1,$2,$3,$4,$5)',[projectId,executionId,result.status,result.durationMs,JSON.stringify(result)]);
  if(require('./commissioningBudget').fenceResult(result))await pool.query('UPDATE active_dast_executions SET status=$3,result=$4 WHERE project_id=$1 AND pipeline_execution_id=$2',[projectId,executionId,result.status,JSON.stringify(result)]);
  await require('./commissioningPhases').finish(pool,context,result);
  await pool.query("UPDATE pipeline_executions SET status=$2,completed_at=NOW(),failure_reason=$3 WHERE id=$1 AND project_id=$4 AND status='RUNNING'",[executionId,result.status.startsWith('COMPLETED')?'COMPLETED':'STAGE_FAILED',result.reason||null,projectId]);
 }catch(error){await require('./commissioningPhases').finish(pool,context,{status:'FAILED',cleanup:result.cleanup});throw error;}
 return result;
}

module.exports = { runPipeline: telemetry.instrumentPipeline(runPipeline, pool), resumeActive, checkCriticalFindings, checkDastGate, dependencyGate };
