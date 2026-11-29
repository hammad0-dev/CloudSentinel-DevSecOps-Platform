'use strict';
// Hourly cost estimate for one project deployment (the shared cluster, nodes and NAT are the administrator's and not
// included). There was no numeric estimate in the code base (only notices), so this is a deliberately pessimistic
// table for ap-south-1 list prices, rounded up. Any planned resource type that is not in the table makes the estimate
// "unknown", and an unknown estimate is treated as over the cap (fail closed).
const USD_PER_HOUR = Object.freeze({
  aws_ecr_repository: 0.001,          // storage of a few images
  aws_iam_role: 0, aws_iam_role_policy: 0,
  aws_cloudwatch_log_group: 0.002,    // ingestion of a small app
  aws_secretsmanager_secret: 0.001,   // USD 0.40 per secret-month
  aws_db_instance: 0.04,              // db.t3.micro (the only allowed class) + 20 GB storage
  aws_db_subnet_group: 0, aws_security_group: 0,
});
const LOAD_BALANCER_PER_HOUR = 0.03;  // network load balancer for a public component (created by the Service)

// summary: engine plan summary [{type, actions}] (optional before planning); classification: engine classification
function estimate({ summary = null, classification = {} } = {}) {
  const items = [], unknown = [];
  const add = (type, count, each) => { if (count > 0) items.push({ type, count, perHour: +(count * each).toFixed(4) }); };
  if (summary) {
    const counts = {};
    for (const r of summary) if ((r.actions || []).includes('create')) counts[r.type] = (counts[r.type] || 0) + 1;
    for (const [type, n] of Object.entries(counts)) {
      if (!(type in USD_PER_HOUR)) unknown.push(type); else add(type, n, USD_PER_HOUR[type]);
    }
  } else {
    const comps = classification.components || [];
    for (const t of ['aws_ecr_repository', 'aws_iam_role', 'aws_iam_role_policy', 'aws_cloudwatch_log_group', 'aws_secretsmanager_secret']) add(t, comps.length, USD_PER_HOUR[t]);
    if (classification.database && classification.database !== 'none') add('aws_db_instance', 1, USD_PER_HOUR.aws_db_instance);
  }
  add('load_balancer', (classification.components || []).filter(c => c.public).length, LOAD_BALANCER_PER_HOUR);
  const perHour = unknown.length ? null : +items.reduce((s, i) => s + i.perHour, 0).toFixed(4);
  return { perHour, items, unknown };
}

// null cap = invalid INFRA_MAX_HOURLY_COST (config.js) = refuse (an automatic apply must have a valid ceiling).
function withinCap(est, cap) {
  if (cap === null || cap === undefined) return { ok: false, reason: 'INFRA_MAX_HOURLY_COST is invalid; automatic deployment is refused until an administrator sets a valid cost cap' };
  if (est.perHour === null) return { ok: false, reason: `the cost of ${est.unknown.join(', ')} is unknown; automatic deployment refused` };
  if (est.perHour > cap) return { ok: false, reason: `estimated cost USD ${est.perHour.toFixed(3)} per hour is over the cap of USD ${Number(cap).toFixed(3)}` };
  return { ok: true };
}

module.exports = { estimate, withinCap, USD_PER_HOUR, LOAD_BALANCER_PER_HOUR };
