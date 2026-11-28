'use strict';
// Plain-text + HTML bodies for the auto-deploy emails (a)-(e) plus the warning and failure notices. Templates take
// only whitelisted fields (project name, architecture, stage names, times, links); the mailer still redacts them.
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// "2026-11-29 01:00 UTC (06:00 Asia/Karachi)"
function when(value) {
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) return 'unknown time';
  const utc = d.toISOString().slice(0, 16).replace('T', ' ');
  const pk = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Karachi', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(d)
    .reduce((o, p) => ({ ...o, [p.type]: p.value }), {});
  const pkText = `${pk.year}-${pk.month}-${pk.day} ${pk.hour}:${pk.minute}`;
  return `${utc} UTC (${pkText.slice(0, 10) === utc.slice(0, 10) ? pkText.slice(11) : pkText} Asia/Karachi)`;
}
const usd = n => (Number.isFinite(Number(n)) ? `USD ${Number(n).toFixed(3)} per hour` : 'unknown');

// lines: array of strings (text) ; html built from the same paragraphs, links rendered as anchors.
function build(subject, paragraphs, links = []) {
  const text = [...paragraphs, ...links.map(l => `${l.label}: ${l.url}`), '', '-- CloudSentinel (automatic message)'].join('\n');
  const html = `<div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5">${paragraphs.map(p => `<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('')}`
    + `${links.map(l => `<p><a href="${esc(l.url)}">${esc(l.label)}</a></p>`).join('')}<p style="color:#666">CloudSentinel (automatic message)</p></div>`;
  return { subject: `CloudSentinel: ${subject}`, text, html };
}
const project = p => `project "${p.name || `#${p.id}`}" (#${p.id})`;

const templates = {
  // (a)
  confirmArchitecture: ({ project: p, architecture, components = [], estimate, ttlHours, link }) => build(`confirm the architecture of ${project(p)}`, [
    `The latest pipeline run of ${project(p)} passed every gate, so it can be deployed to the shared EKS cluster.`,
    `Detected architecture: ${architecture}${components.length ? ` (components: ${components.join(', ')})` : ''}.`,
    `Estimated cost while deployed: ${usd(estimate)} (project resources only; the shared cluster is run by the administrator).`,
    `After you confirm, CloudSentinel plans, checks and applies the infrastructure and deploys the app automatically. It is destroyed automatically ${ttlHours} hours after it starts; you can destroy it earlier at any time.`,
    'Nothing is created until you confirm. The link works once, only while you are signed in, and expires in 24 hours.',
  ], [{ label: 'Review and confirm', url: link }]),
  // (b)
  deploymentStarted: ({ project: p, expiresAt, destroyLink, cloudUrl, estimate }) => build(`deployment of ${project(p)} started`, [
    `The architecture of ${project(p)} is confirmed. CloudSentinel is now applying the project infrastructure (container registry, IAM role, log group, secret) and will roll out the app once the image of a passing run is available.`,
    `Estimated cost: ${usd(estimate)}. The deployment is destroyed automatically at ${when(expiresAt)}; you get a warning 30 minutes before.`,
    'You can destroy your deployment at any time: use the link below, or the "Destroy my deployment" button in the Auto deploy panel on the Cloud page.',
  ], [{ label: 'Destroy my deployment', url: destroyLink }, { label: 'Cloud page', url: cloudUrl }]),
  // (c)
  pipelineStatus: ({ project: p, executionId, status, stages = [], blockedReason, deployment, reportLink }) => build(`pipeline run ${executionId} of ${project(p)}: ${status}`, [
    `Pipeline run ${executionId} finished with status ${status}.`,
    stages.length ? `Stages:\n${stages.map(s => `- ${s.stage}: ${s.result}`).join('\n')}` : 'No stage results were recorded.',
    ...(blockedReason ? [`Blocked because: ${blockedReason}`] : []),
    ...(deployment ? [`Deployment: ${deployment}`] : []),
  ], [{ label: 'Execution report', url: reportLink }]),
  deploymentRefused: ({ project: p, reason }) => build(`deployment of ${project(p)} was not started`, [
    `CloudSentinel did not deploy ${project(p)}: ${reason}.`,
    'Nothing was applied. When the cause is fixed, confirm the architecture again on the Cloud page.',
  ]),
  // (d)
  destroyed: ({ project: p, reason, at }) => build(`deployment of ${project(p)} destroyed`, [
    `The deployment of ${project(p)} was destroyed at ${when(at)}.`,
    `Reason: ${{ owner: 'you destroyed it', admin: 'an administrator destroyed it', ttl: 'the auto-destroy timer expired', recovery: 'the apply failed and the partial infrastructure was removed' }[reason] || reason}.`,
    'Run the pipeline again and confirm the architecture to deploy again.',
  ]),
  ttlWarning: ({ project: p, expiresAt, destroyLink }) => build(`${project(p)} will be destroyed in 30 minutes`, [
    `The deployment of ${project(p)} will be destroyed automatically at ${when(expiresAt)}.`,
    'You do not need to do anything. To remove it now, use the link or the "Destroy my deployment" button on the Cloud page.',
  ], [{ label: 'Destroy my deployment now', url: destroyLink }]),
  destroyFailed: ({ project: p, at, reason }) => build(`destroying ${project(p)} FAILED`, [
    `Destroying the deployment of ${project(p)} failed at ${when(at)}: ${reason}.`,
    'Resources may still exist and cost money. The administrator has been notified and must review it.',
  ]),
  applyFailed: ({ project: p, at, recovered }) => build(`deployment of ${project(p)} failed`, [
    `Applying the infrastructure of ${project(p)} failed at ${when(at)}.`,
    recovered ? 'The partially created resources were destroyed automatically (recovery destroy). Nothing is left running.' : 'The automatic recovery destroy did not complete; the administrator has been notified.',
  ]),
  // (e)
  adminIdle: ({ idleSince, hours }) => build('shared EKS environment is idle', [
    `The shared EKS environment has had no active project deployments since ${when(idleSince)} (${hours} hours or more).`,
    'It keeps costing money (cluster, nodes, NAT gateway) until it is destroyed. If no deployment is planned, destroy it with the runbook (docs/eks-live-test-runbook.md, section 7).',
  ]),
};

module.exports = { templates, when, esc };
