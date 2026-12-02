'use strict';
// Plain-text + HTML bodies for the auto-deploy emails (a)-(e) plus the warning and failure notices. Templates take
// only whitelisted fields (project name, architecture, stage names, times, links); the mailer still redacts them.
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const DEFAULT_TZ = 'Asia/Karachi';
// "2026-11-29 01:00 UTC (06:00 Asia/Karachi)"; tz is the recipient's IANA timezone (users.timezone), default Asia/Karachi.
function when(value, tz = DEFAULT_TZ) {
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) return 'unknown time';
  const utc = d.toISOString().slice(0, 16).replace('T', ' ');
  let parts;
  try {
    parts = new Intl.DateTimeFormat('en-GB', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(d);
  } catch {
    return when(d, DEFAULT_TZ);
  }
  const p = parts.reduce((o, x) => ({ ...o, [x.type]: x.value }), {});
  const local = `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}`;
  return `${utc} UTC (${local.slice(0, 10) === utc.slice(0, 10) ? local.slice(11) : local} ${tz})`;
}
// Rewrites the default-timezone times that when() put into a rendered email for the recipient's timezone. Templates
// stay timezone-free; the owner's timezone is applied once, when the email is addressed (service.notifyOwner).
const STAMP = /(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC \([^()]* Asia\/Karachi\)/g;
function localizeTimes(value, tz) {
  if (typeof value !== 'string' || !tz || tz === DEFAULT_TZ) return value;
  try { new Intl.DateTimeFormat('en-GB', { timeZone: tz }); } catch { return value; }
  return value.replace(STAMP, (_, utc) => when(new Date(`${utc.replace(' ', 'T')}:00Z`), tz));
}
const usd = n => (Number.isFinite(Number(n)) ? `USD ${Number(n).toFixed(3)} per hour` : 'unknown');

// lines: array of strings (text) ; html built from the same paragraphs, links rendered as anchors.
function build(subject, paragraphs, links = []) {
  const text = [...paragraphs, ...links.map(l => `${l.label}: ${l.url}`), '', '-- CloudSentinel (automatic message)'].join('\n');
  const html = `<div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5">${paragraphs.map(p => `<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('')}`
    + `${links.map(l => `<p><a href="${esc(l.url)}">${esc(l.label)}</a></p>`).join('')}<p style="color:#666">CloudSentinel (automatic message)</p></div>`;
  return { subject: `CloudSentinel: ${subject}`, text, html };
}
// PASSED / BLOCKED (a security gate stopped the run) / FAILED, from the stored pipeline status.
function outcomeOf(status, failureReason = '') {
  if (status === 'COMPLETED') return 'PASSED';
  if (status === 'NEEDS_FIX') return 'NEEDS FIX';
  // the orchestrator's gate messages: "... security vulnerability found in <stage> stage", "SAST security review
  // required", "Committed secret found", "... gate blocked"; anything else (ERROR, Promote failed, ...) is FAILED.
  if (/blocked|security vulnerability|security review required|committed secret|policy/i.test(String(failureReason || '')) || /BLOCKED|AWAITING/i.test(String(status || ''))) return 'BLOCKED';
  return 'FAILED';
}
const project = p => `project "${p.name || `#${p.id}`}" (#${p.id})`;

const templates = {
  // (a)
  confirmArchitecture: ({ project: p, architecture, components = [], estimate, ttlHours, link, changedFrom = null }) => build(`confirm the architecture of ${project(p)}`, [
    `The latest pipeline run of ${project(p)} passed every gate, so it can be deployed to the shared EKS cluster.`,
    `Detected architecture: ${architecture}${components.length ? ` (components: ${components.join(', ')})` : ''}.`,
    `Estimated cost while deployed: ${usd(estimate)} (project resources only; the shared cluster is run by the administrator).`,
    ...(changedFrom ? [`The architecture changed since you last confirmed it (was: ${changedFrom}), so it must be confirmed again.`] : []),
    `After you confirm, CloudSentinel plans, checks and applies the infrastructure, deploys the app and gives it a public load-balancer URL automatically. It is destroyed automatically ${ttlHours} hours after it starts; you can destroy it earlier at any time.`,
    'You confirm once per project: later pushes that pass every gate are deployed automatically while the architecture stays the same.',
    'Nothing is created until you confirm. The link works once, only while you are signed in, and expires in 24 hours.',
  ], [{ label: 'Review and confirm', url: link }]),
  // (b)
  deploymentStarted: ({ project: p, expiresAt, destroyLink, cloudUrl, estimate, automatic = false, sharedEnv = null, sharedHourly = null }) => build(`deployment of ${project(p)} started`, [
    `${automatic ? `A pipeline run of ${project(p)} passed every gate and its architecture was confirmed before, so it is being deployed automatically.` : `The architecture of ${project(p)} is confirmed.`} CloudSentinel is now applying the project infrastructure (container registry, IAM role, log group, secret) and will roll out the app once the image of a passing run is available. You get another email with the live URL when it is ready.`,
    ...(sharedEnv ? [`Shared environment: ${sharedEnv === 'created' ? 'created for this deployment (it is destroyed automatically once no deployment uses it)' : sharedEnv === 'creating' ? 'creating' : 'running (reused)'}.`] : []),
    `Estimated cost: ${usd(estimate)}${sharedHourly ? ` for the project, plus about ${usd(sharedHourly)} for the shared environment` : ''}. The deployment is destroyed automatically at ${when(expiresAt)}; you get a warning 30 minutes before.`,
    'You can destroy your deployment at any time: use the link below, or the "Destroy my deployment" button in the Auto deploy panel on the Cloud page.',
  ], [{ label: 'Destroy my deployment', url: destroyLink }, { label: 'Cloud page', url: cloudUrl }]),
  // (c)
  pipelineStatus: ({ project: p, executionId, status, outcome = outcomeOf(status), stages = [], blockedReason, deployment, liveUrl = null, reportLink, needsFix = [] }) => build(`pipeline run ${executionId} of ${project(p)}: ${outcome}`, [
    `Pipeline run ${executionId} ${{ PASSED: 'passed every gate', BLOCKED: 'was blocked by a security gate', FAILED: 'failed', 'NEEDS FIX': 'stopped because a file in your repository needs a fix' }[outcome] || 'finished'} (status ${status}).`,
    ...(outcome === 'NEEDS FIX' ? [
      `What to fix:\n${(needsFix.length ? needsFix : [{ file: 'your files', error: blockedReason || 'validation failed', hint: '' }]).slice(0, 10).map(x => `- ${x.file}${x.line ? ` line ${x.line}` : ''}: ${x.error}${x.hint ? `\n  How to fix: ${x.hint}` : ''}`).join('\n')}`,
      'Fix the file and push again. The next push runs the pipeline again and continues to DAST and Promote when your files are valid. Nothing was deployed from this run.',
    ] : []),
    stages.length ? `Stages:\n${stages.map(s => `- ${s.stage}: ${s.result}`).join('\n')}` : 'No stage results were recorded.',
    ...(blockedReason && outcome !== 'NEEDS FIX' ? [`${outcome === 'PASSED' ? 'Not deployable' : outcome === 'BLOCKED' ? 'Blocked' : 'Failed'} because: ${blockedReason}`] : []),
    ...(deployment ? [`Deployment: ${deployment}`] : []),
    ...(liveUrl ? [`Live URL: ${liveUrl}`] : []),
  ], [{ label: 'Execution report', url: reportLink }]),
  // the app is rolled out and reachable through its load balancer
  deploymentReady: ({ project: p, liveUrl, health = null, expiresAt, destroyLink, cloudUrl }) => build(`${project(p)} is live`, [
    `The deployment of ${project(p)} is ready. Its public URL (load balancer) is:\n${liveUrl}`,
    ...(health ? [`Health check (GET ${health.path || '/'}): ${health.ok ? 'healthy' : 'not healthy yet'}${health.detail ? ` (${health.detail})` : ''}.${health.ok ? '' : ' A new load balancer can need a few more minutes; the Cloud page shows the current state.'}`] : []),
    'A new load balancer can take a few minutes until its name resolves everywhere. The URL uses plain HTTP (no TLS certificate is configured).',
    `It is destroyed automatically at ${when(expiresAt)}; you get a warning 30 minutes before. You can destroy it at any time with the link below or the "Destroy my deployment" button on the Cloud page.`,
  ], [{ label: 'Open the app', url: liveUrl }, { label: 'Destroy my deployment', url: destroyLink }, { label: 'Cloud page', url: cloudUrl }]),
  // npm run mail:test
  mailTest: ({ at, transport }) => build('test email', [
    `This is a test email from CloudSentinel, sent at ${when(at)} through ${transport}.`,
    'If you can read it, email delivery for pipeline and deployment notifications works.',
  ]),
  deploymentRefused: ({ project: p, reason, automatic = false }) => build(`deployment of ${project(p)} was not started`, [
    `CloudSentinel did not deploy ${project(p)}: ${reason}.`,
    automatic ? 'Nothing was applied. The next pipeline run that passes every gate tries again automatically once the cause is fixed.' : 'Nothing was applied. When the cause is fixed, confirm the architecture again on the Cloud page.',
  ]),
  deploymentWaiting: ({ project: p, architecture, cloudUrl }) => build(`deployment of ${project(p)} is waiting for the shared environment`, [
    `You confirmed the ${architecture} architecture of ${project(p)}, but the shared EKS environment is not running, so nothing was deployed and nothing was applied.`,
    'The deployment is waiting until the environment is up: your confirmation is kept, so the next push that passes every gate deploys automatically once the environment is running. You can also press "Confirm and deploy" on the Cloud page then.',
  ], [{ label: 'Open the Cloud page', url: cloudUrl }]),
  sharedCreating: ({ project: p, hourly }) => build(`shared environment: creating for ${project(p)}`, [
    `The shared EKS environment is not running, so CloudSentinel is creating it now for the deployment of ${project(p)} (plan, policy checks, apply, platform). This takes about 20 to 30 minutes; then the project is deployed and you get an email with the live URL.`,
    `The shared environment costs about ${usd(hourly)} while it runs. It is destroyed automatically once no deployment uses it.`,
  ]),
  sharedFailed: ({ reason, at }) => build('shared EKS environment: action needed', [
    `An automatic action on the shared EKS environment failed at ${when(at)}: ${reason}.`,
    'The kill switch was restored. The next automatic deployment continues from the failed step; a failed destroy is retried by the timer. Check for leftover resources (docs/eks-live-test-runbook.md, section 8) if it keeps failing.',
  ]),
  // (d)
  destroyed: ({ project: p, reason, at, standing = false }) => build(`deployment of ${project(p)} destroyed`, [
    `The deployment of ${project(p)} was destroyed at ${when(at)}.`,
    `Reason: ${{ owner: 'you destroyed it', admin: 'an administrator destroyed it', ttl: 'the auto-destroy timer expired', recovery: 'the apply failed and the partial infrastructure was removed' }[reason] || reason}.`,
    standing ? 'The next pipeline run that passes every gate deploys it again automatically (the architecture is already confirmed).' : 'Run the pipeline again and confirm the architecture to deploy again.',
  ]),
  ttlWarning: ({ project: p, expiresAt, destroyLink }) => build(`${project(p)} will be destroyed in 30 minutes`, [
    `The deployment of ${project(p)} will be destroyed automatically at ${when(expiresAt)}.`,
    'You do not need to do anything. To remove it now, use the link or the "Destroy my deployment" button on the Cloud page.',
  ], [{ label: 'Destroy my deployment now', url: destroyLink }]),
  destroyFailed: ({ project: p, at, reason, retry = false }) => build(`destroying ${project(p)} FAILED`, [
    `Destroying the deployment of ${project(p)} failed at ${when(at)}: ${reason}.`,
    retry ? 'Nothing was removed yet and the resources still cost money. The destroy is retried automatically every minute once the AWS sign-in works again.'
      : 'Resources may still exist and cost money. The administrator has been notified and must review it.',
  ]),
  // Problems only an operator can fix (service.js ACTION_CODES). Nothing was created or destroyed by the attempt.
  actionNeeded: ({ code, reason, at }) => build({
    AWS_LOGIN_EXPIRED: 'AWS sign-in needed', AWS_LOGIN_UNCHECKED: 'AWS sign-in could not be checked',
    SHARED_ENV_UNREACHABLE: 'shared EKS cluster unreachable (public IP changed?)', SHARED_ENV_BUSY: 'shared EKS cluster busy',
    LOCAL_TFVARS_MISSING: 'local.tfvars missing', SHARED_ENV_UNCHECKED: 'shared EKS cluster could not be checked',
  }[code] || 'action needed', [
    `An automatic deployment step stopped at ${when(at)}: ${reason}.`,
    {
      AWS_LOGIN_EXPIRED: 'What to do: run the aws login command above on the machine that runs CloudSentinel.',
      SHARED_ENV_UNREACHABLE: 'What to do: run scripts/init-local-tfvars.sh --force, then apply the CIDR change by hand (docs/auto-deploy.md, "Cluster unreachable"). CloudSentinel never creates a second cluster in this case.',
      LOCAL_TFVARS_MISSING: 'What to do: run scripts/init-local-tfvars.sh.',
    }[code] || 'What to do: check the message above.',
    'Nothing was created or destroyed by this attempt. A shared-environment creation continues from the step that failed on the next passing push or Confirm on the Cloud page; a due destroy is retried by the timer.',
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

module.exports = { templates, when, localizeTimes, esc, outcomeOf };
