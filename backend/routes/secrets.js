// Module 9 / SRS FR-20: Secrets. Metadata only: secret values are never returned (services/secretsService.js).
// Roles on every endpoint: owner / platform admin (read + write), member (read only, 403 on writes), anyone else 404.
//   GET    /api/secrets/projects                           projects whose secrets the caller can open (own + shared)
//   GET    /api/secrets/projects/:projectId                metadata, policy, role, canEditPolicies, injection (Minikube or EKS)
//   PUT    /api/secrets/projects/:projectId/policies       rotation days / expiry date of one secret
//   PUT    /api/secrets/projects/:projectId/type-policies  rotation days for a Secret type (inherited by its secrets)
//   POST   /api/secrets/projects/:projectId/:name/rotate   rotate (Kubernetes Secret or AWS Secrets Manager); records who/when
//   POST   /api/secrets/projects/:projectId/secrets        add a secret (Kubernetes and/or AWS Secrets Manager); value never returned
//   GET    /api/secrets/projects/:projectId/injection      which secrets each Deployment's pods receive (names only)
//   GET    /api/secrets/projects/:projectId/members        read-only members
//   POST   /api/secrets/projects/:projectId/members        add a member by email
//   DELETE /api/secrets/projects/:projectId/members/:userId
const express = require('express');
const auth = require('../middleware/auth');

function create({ db = require('../db'), service = require('../services/secretsService'), deps } = {}) {
  const router = express.Router();
  router.use(auth);
  router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  const handle = (fn, unavailable) => async (req, res) => {
    try { const r = await fn(req); res.status(r.code).json(r.body); }
    catch { res.status(503).json({ error: unavailable }); }
  };
  router.get('/projects', handle(req => service.accessibleProjects(db, req.user), 'Projects unavailable'));
  router.get('/projects/:projectId', handle(req => service.list(db, req.user, req.params.projectId, deps), 'Secrets inventory unavailable'));
  router.put('/projects/:projectId/policies', handle(req => service.setPolicy(db, req.user, req.params.projectId, req.body, deps), 'Secret policy could not be saved'));
  router.put('/projects/:projectId/type-policies', handle(req => service.setTypePolicy(db, req.user, req.params.projectId, req.body, deps), 'Type policy could not be saved'));
  router.get('/projects/:projectId/injection', handle(req => service.injection(db, req.user, req.params.projectId, deps), 'Secret injection unavailable'));
  router.get('/projects/:projectId/members', handle(req => service.members(db, req.user, req.params.projectId, deps), 'Members unavailable'));
  router.post('/projects/:projectId/members', handle(req => service.addMember(db, req.user, req.params.projectId, req.body, deps), 'Member could not be added'));
  router.delete('/projects/:projectId/members/:userId', handle(req => service.removeMember(db, req.user, req.params.projectId, req.params.userId, deps), 'Member could not be removed'));
  router.post('/projects/:projectId/secrets', handle(req => service.createSecret(db, req.user, req.params.projectId, req.body, deps), 'The secret could not be created'));
  router.post('/projects/:projectId/:name/rotate', handle(req => service.rotate(db, req.user, req.params.projectId, req.params.name, req.body, deps), 'Rotation failed'));
  return router;
}

module.exports = create();
module.exports.create = create;
