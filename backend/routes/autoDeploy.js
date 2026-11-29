'use strict';
// Auto-deploy API (docs/auto-deploy.md). Every route needs a signed-in user; with AUTO_DEPLOY_ENABLED=false (it is
// on by default) every route answers 404 and does nothing. Link tokens travel in POST bodies only (never in a URL the backend logs).
//   GET  /api/auto-deploy/:projectId/status     owner (or admin): eligibility, timer, deployment state, live URL
//   POST /api/auto-deploy/:projectId/confirm    owner: confirm the detected architecture -> automatic deployment
//   POST /api/auto-deploy/:projectId/destroy    owner (own project only) or admin (any project): destroy the deployment
//   POST /api/auto-deploy/links/describe        {token}: what an emailed link would do (never performs it)
//   POST /api/auto-deploy/links/use             {token}: perform the link's action (same signed-in user only)
// A refusal answers {error, code?}; code is one of SHARED_ENV_DOWN, RUN_NOT_ELIGIBLE, LINK_UNUSABLE, COST_CAP, NOT_OWNER.
const router = require('express').Router();
const pool = require('../db');
const auth = require('../middleware/auth');
const { ownedProject } = require('../services/infrastructurePlanning');
const { config } = require('../services/autoDeploy/config');

router.use(auth);
const service = () => require('../services/autoDeploy').instance();

async function isAdmin(userId) {
  const admins = config().adminEmails.map(e => e.toLowerCase());
  if (!admins.length) return false;
  const email = (await pool.query('SELECT email FROM users WHERE id=$1', [userId])).rows[0]?.email;
  return Boolean(email && admins.includes(String(email).toLowerCase()));
}
// Owner sees their project; an administrator may act on any project; anyone else gets 404 (no existence leak).
async function projectFor(req, { allowAdmin }) {
  const userId = req.user.id;
  try { await ownedProject(pool, userId, req.params.projectId); }
  catch (e) {
    if (!(allowAdmin && e.safe && e.status !== 400 && await isAdmin(userId))) throw e;
  }
  const project = await service().store.projectById(Number(req.params.projectId));
  if (!project) throw Object.assign(new Error('Project not found'), { safe: true, status: 404 });
  return project;
}

function handle(fn) {
  return async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!config().enabled) return res.status(404).json({ error: 'Auto deploy is disabled' });
    try { res.json(await fn(req)); }
    catch (e) {
      const body = e.safe ? { error: e.message, ...(e.code ? { code: e.code } : {}) } : { error: 'Auto deploy unavailable; nothing was changed' };
      res.status(e.safe ? e.status || 409 : 503).json(body);
    }
  };
}

router.post('/links/describe', handle(async req => service().links.describe(req.body?.token, req.user.id)));
router.post('/links/use', handle(async req => {
  const s = service(), d = await s.links.describe(req.body?.token, req.user.id);
  const project = await s.store.projectById(d.projectId);
  if (!project || project.user_id !== req.user.id) throw Object.assign(new Error('Project not found'), { safe: true, status: 404, code: 'NOT_OWNER' });
  if (d.action === 'confirm') return s.confirm(project, req.user.id, { token: req.body.token });
  if (d.action === 'destroy') {
    await s.links.consume(req.body.token, req.user.id, { action: 'destroy', projectId: project.id, currentBinding: `plan:${await s.currentPlanHash(project.id)}` });
    return s.destroy(project, { by: 'owner', actorId: req.user.id });
  }
  throw Object.assign(new Error('Unsupported link'), { safe: true, status: 400 });
}));
// Owner destroys their own project's deployment; an administrator may destroy any project's. Another user's project
// answers 404 and nothing is destroyed. Only project-scoped resources exist behind this route (namespace
// cloudsentinel-p-<id> and the project's engine state); the shared cluster and platform have no destroy route.
router.post('/:projectId/destroy', handle(async req => {
  const project = await projectFor(req, { allowAdmin: true });
  return service().destroy(project, { by: project.user_id === req.user.id ? 'owner' : 'admin', actorId: req.user.id });
}));
router.get('/:projectId/status', handle(async req => service().status(await projectFor(req, { allowAdmin: true }))));
router.post('/:projectId/confirm', handle(async req => service().confirm(await projectFor(req, { allowAdmin: false }), req.user.id, { architecture: typeof req.body?.architecture === 'string' ? req.body.architecture : undefined })));

module.exports = router;
module.exports.isAdmin = isAdmin;
