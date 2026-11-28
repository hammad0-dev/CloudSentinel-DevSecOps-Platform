'use strict';
// Wiring of the auto-deploy service with its real dependencies (one instance per backend process).
const { config } = require('./config');
const { AutoDeploy } = require('./service');
const { PgStore } = require('./store');
const { Mailer } = require('./mailer');
const { Links } = require('./links');
const { kubeDestroyAdapter } = require('./kube');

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
  singleton = new AutoDeploy({
    config: cfg, store, engine,
    mailer: new Mailer({ config: cfg, store }), links: new Links({ store }), kube: kubeDestroyAdapter({ context: cfg.kubeContext }),
    images: { localId: ref => dockerImageId(ref) },
    // Same entry point as the pipeline's Promote stage, for the run whose image is promoted.
    promote: ({ project, run, localImageId }) => require('../promoteStage').runForPipeline({
      pool, projectId: project.id, executionId: run.id, userId: project.user_id,
      stagesCompleted: String(run.stages_completed || '').split(',').map(s => s.trim()).filter(Boolean),
      deployResult: { localImageId, sourceCommit: run.source_commit },
    }),
  });
  return singleton;
}

module.exports = { instance, dockerImageId };
