'use strict';
// Live cluster data per project (services/clusterData.js): EKS for projects deployed there, Minikube otherwise.
// Owner only: another user's project (or an unknown one) answers 404. Read only; Secret values are never returned.
//   GET /api/cluster/projects/:projectId/kubernetes   pods, deployments, services, status, Kyverno policy results
//   GET /api/cluster/projects/:projectId/secrets      Secret metadata: names, age, rotation and sync status
//   GET /api/cluster/projects/:projectId/monitoring   app and cluster events, resource metrics, alerts
const router = require('express').Router();
const auth = require('../middleware/auth');
const pool = require('../db');
const data = require('../services/clusterData');

router.use(auth);
const handle = (load, unavailable) => async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try { const r = await load(pool, req.user, req.params.projectId); res.status(r.code).json(r.body); }
  catch { res.status(503).json({ error: unavailable }); }
};
router.get('/projects/:projectId/kubernetes', handle((p, u, id) => data.kubernetesData(p, u, id), 'Cluster data unavailable'));
router.get('/projects/:projectId/secrets', handle((p, u, id) => data.secretsData(p, u, id), 'Secret metadata unavailable'));
router.get('/projects/:projectId/monitoring', handle((p, u, id) => data.monitoringData(p, u, id), 'Monitoring data unavailable'));

module.exports = router;
