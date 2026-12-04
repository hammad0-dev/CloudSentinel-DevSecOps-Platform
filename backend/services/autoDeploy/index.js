'use strict';
// Wiring of the auto-deploy service with its real dependencies (one instance per backend process).
const { config } = require('./config');
const { AutoDeploy } = require('./service');
const { PgStore } = require('./store');
const { Mailer } = require('./mailer');
const { Links } = require('./links');
const { kubeDestroyAdapter } = require('./kube');
const { SharedEnvironment, sharedRunner } = require('./sharedEnv');
const { ApplyLease } = require('../applyLease');
const { awsLogin } = require('./awsLogin');
const path = require('node:path');

let singleton = null;

// Local Docker image ID of a staging image reference, or null when it is no longer present.
async function dockerImageId(ref, { run = require('../promoteStage').exec } = {}) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$/.test(String(ref || ''))) return null;
  const r = await run(process.env.PROMOTE_DOCKER_BIN || 'docker', ['image', 'inspect', '--format={{.Id}}', ref], { env: { PATH: process.env.PATH, HOME: process.env.HOME, ...(process.env.DOCKER_HOST ? { DOCKER_HOST: process.env.DOCKER_HOST } : {}) }, timeout: 30000 });
  const id = String(r.stdout || '').trim();
  return r.code === 0 && /^sha256:[a-f0-9]{64}$/.test(id) ? id : null;
}

function instance() {
  if (singleton) return singleton;
  const pool = require('../../db');
  const cfg = config();
  const store = new PgStore(pool);
  const { WorkloadInfrastructure } = require('../eksWorkloadEngine');
  const { repositoryFiles } = require('../infrastructurePlanning');
  const engine = new WorkloadInfrastructure({ source: p => repositoryFiles(p, { withCode: true }) });
  const kube = kubeDestroyAdapter({ context: cfg.kubeContext });
  // The kill switch lives in the engine root; the shared-environment state file next to it.
  const lease = new ApplyLease({ root: engine.root });
  const { TOOLS } = require('../eksWorkloadEngine');
  const { redact } = require('../terraformPlanRunner');
  // Sign-in checks (sts get-caller-identity per profile) before creations, destroys and deployments.
  const login = cfg.checkLogin ? awsLogin({ run: require('../promoteStage').exec, aws: TOOLS.aws }) : null;
  const shared = new SharedEnvironment({
    file: path.join(engine.root, 'shared-env', 'state.json'), kube, lease, login,
    cfg: { sharedHourlyCost: cfg.sharedHourlyCost, sharedIdleMinutes: cfg.sharedIdleMinutes, maxHourlyCost: cfg.maxHourlyCost, profile: cfg.shared.profile },
    runner: sharedRunner({ ...cfg.shared, kubeContext: cfg.kubeContext, repoRoot: path.join(__dirname, '../../..'), run: require('../promoteStage').exec, tools: TOOLS, redact }),
  });
  singleton = new AutoDeploy({
    config: cfg, store, engine, lease, shared, login,
    mailer: new Mailer({ config: cfg, store }), links: new Links({ store }), kube,
    images: { localId: ref => dockerImageId(ref) },
    // Same entry point as the pipeline's Promote stage, for the run whose image is promoted.
    promote: ({ project, run, localImageId, imageIds }) => require('../promoteStage').runForPipeline({
      pool, projectId: project.id, executionId: run.id, userId: project.user_id,
      stagesCompleted: String(run.stages_completed || '').split(',').map(s => s.trim()).filter(Boolean),
      deployResult: { localImageId, sourceCommit: run.source_commit, ...(imageIds ? { imageIds } : {}) },
    }),
  });
  return singleton;
}

module.exports = { instance, dockerImageId };
