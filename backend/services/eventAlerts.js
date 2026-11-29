'use strict';
// Module 11 / SRS FR-19.1-19.2: security alerts from real events, next to the threshold rules of threatDetection.js.
//   pipeline_blocked     a run stopped by a security gate (STAGE_FAILED)                       HIGH
//   pipeline_needs_fix   a run waiting for a file fix (NEEDS_FIX)                               MEDIUM
//   hardcoded_secret     an open SAST / IaC finding about credentials in code or configuration  the finding's, at least HIGH
//   cloudtrail_suspicious_api  CloudTrail events that weaken logging, open access or touch root (only when
//                        CLOUDTRAIL_ALERTS=on; read-only lookup-events; off by default)
// Each detection carries the affected component, the event time and a dedupe key (alertStore: one active alert per
// rule + key). Metadata only: no secret values, no request bodies.
const DAY = 86400e3;
const HARDCODED = /CWE-(798|259|321|522)\b|hard-?coded|secret|password|(api|access)[ _-]?key|credential|private key/i;
const RANK = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const atLeast = (s, min) => (RANK.indexOf(s) >= RANK.indexOf(min) ? s : min);
const clip = (s, n = 200) => String(s ?? '').slice(0, n);

async function optional(pool, sql, params) {
  try { return (await pool.query(sql, params)).rows; }
  catch (e) { if (e?.code === '42P01' || e?.code === '42703') return []; throw e; }
}

async function pipelineDetections(pool, now = new Date()) {
  const rows = await optional(pool, `SELECT e.id, e.project_id, e.status, e.failure_reason, e.stages_completed, e.completed_at, e.started_at, p.name AS project_name
    FROM pipeline_executions e JOIN projects p ON p.id = e.project_id
    WHERE e.status IN ('STAGE_FAILED', 'NEEDS_FIX') AND COALESCE(e.completed_at, e.started_at) >= $1`, [new Date(now.getTime() - DAY).toISOString()]);
  return rows.map(r => {
    const needsFix = r.status === 'NEEDS_FIX';
    const passed = String(r.stages_completed || '').split(',').map(s => s.trim()).filter(s => s && s !== 'Deploy');
    const stage = needsFix ? 'file validation' : ['SAST', 'Dependency', 'IaC', 'DAST'].find(s => !passed.includes(s)) || 'a gate';
    return { rule: needsFix ? 'pipeline_needs_fix' : 'pipeline_blocked', severity: needsFix ? 'MEDIUM' : 'HIGH', source: 'backend', projectId: r.project_id,
      details: { key: `run:${r.id}`, pipelineExecutionId: r.id, component: `Pipeline run #${r.id} of ${clip(r.project_name, 80)} (${stage})`, eventAt: r.completed_at || r.started_at,
        description: needsFix ? `Run #${r.id} needs a file fix before it can continue: ${clip(r.failure_reason, 200)}` : `Run #${r.id} was blocked by the ${stage} gate: ${clip(r.failure_reason, 200)}` } };
  });
}

async function hardcodedSecretDetections(pool) {
  const rows = await optional(pool, `SELECT f.id, f.project_id, f.source, f.identity, f.title, f.severity, f.location, f.references_json, f.first_seen, p.name AS project_name
    FROM governance_findings f JOIN projects p ON p.id = f.project_id WHERE f.status = 'OPEN' AND f.source IN ('SAST', 'IAC')`, []);
  return rows.filter(r => HARDCODED.test(`${r.title} ${r.identity} ${JSON.stringify(r.references_json || [])}`)).map(r => ({
    rule: 'hardcoded_secret', severity: atLeast(String(r.severity || 'HIGH').toUpperCase(), 'HIGH'), source: 'backend', projectId: r.project_id,
    details: { key: `finding:${r.id}`, findingId: r.id, component: `${r.source === 'IAC' ? 'Configuration' : 'Code'} ${clip(r.location, 160) || 'location not reported'}`, eventAt: r.first_seen,
      description: `${r.source} found a hardcoded credential in ${clip(r.project_name, 80)}: ${clip(r.title, 160)}. Move it to the Secrets page and rotate it.` },
  }));
}

// CloudTrail (read-only lookup-events). Each rule: event name, severity, what it means.
const CLOUDTRAIL = [
  ['StopLogging', 'CRITICAL', 'CloudTrail logging was stopped'], ['DeleteTrail', 'CRITICAL', 'A CloudTrail trail was deleted'],
  ['DeleteFlowLogs', 'HIGH', 'VPC flow logs were deleted'], ['PutBucketPolicy', 'HIGH', 'An S3 bucket policy was changed'],
  ['AuthorizeSecurityGroupIngress', 'MEDIUM', 'A security group was opened for inbound traffic'], ['CreateAccessKey', 'HIGH', 'A new IAM access key was created'],
  ['AttachUserPolicy', 'HIGH', 'An IAM policy was attached to a user'], ['ConsoleLogin', 'HIGH', 'Console sign-in failed'],
];
function cloudTrailFromEvents(events) {
  const out = [];
  for (const e of events || []) {
    const rule = CLOUDTRAIL.find(([name]) => name === e.EventName);
    if (!rule) continue;
    let detail = {};
    try { detail = JSON.parse(e.CloudTrailEvent || '{}'); } catch { detail = {}; }
    const root = detail.userIdentity?.type === 'Root';
    if (rule[0] === 'ConsoleLogin' && detail.responseElements?.ConsoleLogin !== 'Failure' && !root) continue;
    if (rule[0] === 'AuthorizeSecurityGroupIngress' && !/0\.0\.0\.0\/0|::\/0/.test(JSON.stringify(detail.requestParameters || {}))) continue;
    out.push({ rule: 'cloudtrail_suspicious_api', severity: root ? 'CRITICAL' : rule[1], source: 'backend', projectId: null,
      details: { key: `cloudtrail:${clip(e.EventId, 80)}`, origin: 'cloudtrail', eventName: rule[0], eventAt: e.EventTime || null, component: `AWS ${clip(detail.eventSource || 'API', 60)} (${rule[0]})`,
        actor: root ? 'root user' : clip(detail.userIdentity?.type, 40) || null, sourceIp: clip(detail.sourceIPAddress, 60) || null,
        description: `${rule[2]}${root ? ' by the root user' : ''}.` } });
  }
  return out;
}
// lookup: async (eventName) => [CloudTrail lookup-events records]; only used when CLOUDTRAIL_ALERTS=on.
async function cloudTrailDetections({ lookup, env = process.env }) {
  if (env.CLOUDTRAIL_ALERTS !== 'on' || !lookup) return { status: 'off', detections: [] };
  try {
    const events = (await Promise.all(CLOUDTRAIL.map(([name]) => lookup(name)))).flat();
    return { status: 'observed', detections: cloudTrailFromEvents(events) };
  } catch { return { status: 'unavailable', detections: [] }; }
}
function awsLookup({ run = require('./promoteStage').exec, env = process.env } = {}) {
  const profile = /^[A-Za-z0-9_-]{1,64}$/.test(env.CLOUDTRAIL_AWS_PROFILE || '') ? env.CLOUDTRAIL_AWS_PROFILE : 'cloudsentinel-dev';
  const os = require('node:os');
  return async name => {
    const start = new Date(Date.now() - 60 * 60e3).toISOString();
    const r = await run('aws', ['cloudtrail', 'lookup-events', '--region', require('./eksWorkload').REGION, '--profile', profile, '--start-time', start,
      '--lookup-attributes', `AttributeKey=EventName,AttributeValue=${name}`, '--max-results', '50', '--output', 'json'], { env: { PATH: `${os.homedir()}/.local/bin:/usr/local/bin:/usr/bin:/bin`, HOME: os.homedir(), AWS_PAGER: '' }, timeout: 30000 });
    if (r.code !== 0) throw new Error('lookup failed');
    return JSON.parse(r.stdout || '{}').Events || [];
  };
}

async function detectAll({ pool, now = new Date(), lookup = null, env = process.env }) {
  const [pipelines, secrets, trail] = await Promise.all([pipelineDetections(pool, now), hardcodedSecretDetections(pool), cloudTrailDetections({ lookup, env })]);
  return { detections: [...pipelines, ...secrets, ...trail.detections], cloudTrail: trail.status };
}

function start({ pool, createAlert, intervalMs = 60000, env = process.env, onError = () => {} }) {
  const lookup = env.CLOUDTRAIL_ALERTS === 'on' ? awsLookup({ env }) : null;
  const tick = async () => {
    try { for (const d of (await detectAll({ pool, lookup, env })).detections) { try { await createAlert(d); } catch (e) { onError(e); } } }
    catch (e) { onError(e); }
  };
  const timer = setInterval(tick, intervalMs); timer.unref?.();
  setTimeout(tick, 15000).unref?.();
  return { tick, stop: () => clearInterval(timer) };
}

module.exports = { pipelineDetections, hardcodedSecretDetections, cloudTrailFromEvents, cloudTrailDetections, detectAll, start, CLOUDTRAIL };
