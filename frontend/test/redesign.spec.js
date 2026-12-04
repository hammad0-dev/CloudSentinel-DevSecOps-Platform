// Redesigned pages in a real browser with explicit API fixtures (never imported by application code).
import { test, expect } from '@playwright/test';

const projects = [{ id: 1, name: 'FIXTURE shop', repo_url: 'https://github.com/fixture/shop', language: 'Python', framework: 'Flask', created_at: '2026-11-01T00:00:00Z' }, { id: 3, name: 'FIXTURE blog', repo_url: 'https://github.com/fixture/blog', language: 'Node.js', created_at: '2026-11-02T00:00:00Z' }];
const summary = { total: 9, bySeverity: [{ name: 'CRITICAL', value: 2 }, { name: 'HIGH', value: 3 }, { name: 'MEDIUM', value: 4 }], bySource: [{ name: 'SAST', value: 9 }], byStatus: [{ name: 'OPEN', value: 9 }], score: { value: 64, assessedSlots: 3, totalSlots: 5 }, recentScans: [], compliance: null, byProject: [], trend: [], priority: [] };
const now = () => new Date().toISOString();
const FAKE_ACCOUNT = '123456789012'; // a placeholder 12-digit account number (not a real account)
const run40 = { id: 40, status: 'NEEDS_FIX', triggered_by: 'push', started_at: '2026-11-29T10:00:00Z', stages_completed: 'SAST,Dependency,IaC', failure_reason: 'Needs fix: 1 problem', needs_fix: { problems: [{ file: 'Dockerfile', line: 1, error: 'unknown instruction: FORM', hint: 'Use FROM.' }] } };
const board = { projects: [
  { id: 1, name: 'FIXTURE shop', latestRun: { id: 40, status: 'NEEDS_FIX', startedAt: '2026-11-29T10:00:00Z', triggeredBy: 'push' }, openFindings: { CRITICAL: 2, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0, total: 3 }, deployment: { status: 'ACTIVE', open: true, liveUrl: null, liveUrlStatus: 'pending', health: { status: 'pending' } } },
  { id: 3, name: 'FIXTURE blog', latestRun: null, openFindings: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, total: 0 }, deployment: { status: 'NONE', open: false } },
], latestRuns: [{ projectId: 1, projectName: 'FIXTURE shop', id: 40, status: 'NEEDS_FIX', startedAt: '2026-11-29T10:00:00Z', triggeredBy: 'push' }] };
const alerts = [
  { id: 11, rule: 'k8s_pod_restart_loop', severity: 'CRITICAL', status: 'OPEN', source: 'k8s', project_id: 1, created_at: '2026-11-29T10:00:00Z', details: { namespace: 'cs-p-1', pod: 'app-1', container: 'web', restarts: 9, description: 'Pod restarted 9 times' } },
  { id: 12, rule: 'failed_login_burst', severity: 'HIGH', status: 'OPEN', source: 'backend', created_at: '2026-11-29T09:00:00Z', details: { count: 12, ip: '10.0.0.5' } },
];
const secretRow = (role, o = {}) => ({ namespace: 'cloudsentinel-p-1', name: 'db-creds', type: 'Opaque', source: 'CloudSentinel deployment', keysCount: 2, value: '••••••••', ageDays: 40, lastChangedAt: '2026-10-20T00:00:00Z',
  rotation: { status: 'OVERDUE', text: 'Rotation overdue by 10 days' }, expiry: { status: 'EXPIRING_SOON', text: 'Expires in 3 days' }, policy: { rotationDays: 30, expiresAt: '2026-12-02', inherited: false },
  usedBy: [{ deployment: 'p1-app', via: 'envFrom', container: 'web' }], lastRotation: null, role, canEditPolicies: role !== 'member', canRotate: role !== 'member', rotateBlockedReason: role === 'member' ? 'Read-only access' : null, ...o });
const secretsBody = (role) => ({ projectId: 1, role, canEditPolicies: role !== 'member', canRotate: role !== 'member', canManageMembers: role !== 'member', cluster: 'eks', clusterType: 'AWS EKS', context: 'cloudsentinel-eks', namespace: 'cloudsentinel-p-1', status: 'observed', observedAt: now(), expiryWarnDays: 14, policiesAvailable: true, typePoliciesAvailable: true,
  create: { targets: ['kubernetes', 'aws-secrets-manager', 'both'], encryption: { kubernetes: 'Kubernetes Secret on EKS: API data is envelope-encrypted at rest by EKS (AWS-owned KMS key)', 'aws-secrets-manager': 'AWS Secrets Manager: encrypted with KMS', both: 'AWS Secrets Manager: encrypted with KMS; Kubernetes Secret on EKS' } },
  typePolicies: [{ type: 'Opaque', rotationDays: 90 }], secrets: [secretRow(role)], injection: { status: 'observed', deployments: [{ deployment: 'p1-app', secrets: [{ secret: 'db-creds', via: 'envFrom', container: 'web' }] }] } });

async function setup(page, { role = 'owner' } = {}) {
  const seen = []; let logCalls = 0;
  await page.addInitScript(() => localStorage.setItem('cloudsentinel_token', 'browser-fixture-only'));
  await page.route('**/api/**', async (route) => {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    seen.push({ path: p, query: url.search, method: req.method(), body: req.postData() });
    const json = (body, status = 200) => route.fulfill({ status, json: body });
    if (p === '/api/auth/me') return json({ user: { id: 1, fullName: 'Fixture user' } });
    if (p === '/api/projects') return json({ projects });
    if (p === '/api/projects/summary') return json(board);
    if (p === '/api/projects/1') return json({ project: projects[0] });
    if (p === '/api/projects/1/scans') return json({ scans: [{ id: 9, scan_type: 'SAST', status: 'COMPLETED', total_issues: 4, critical: 1, high: 1, medium: 2, low: 0, completed_at: '2026-11-29T10:01:00Z' }] });
    if (/^\/api\/projects\/\d+\/pipelines$/.test(p)) return json({ pipelines: p.includes('/1/') ? [run40] : [] });
    if (p === '/api/governance/sync') return json({ sources: [] });
    if (p === '/api/governance/summary') return json(summary);
    if (p === '/api/governance/findings') return json({ findings: url.searchParams.get('search') === 'CWE-798' ? [{ id: 5, project_name: 'FIXTURE shop', source: 'SAST', title: 'Hardcoded password', identity: 'ml:hardcoded:CWE-798', severity: 'HIGH', status: 'OPEN', location: 'app/config.py:4', references_json: ['CWE-798'] }] : [], total: 0, page: 1, pageSize: 25 });
    if (/^\/api\/reports\/projects\/1\/executions\/40$/.test(p)) return json({ execution: { id: 40, project_id: 1, name: 'FIXTURE shop', status: 'COMPLETED', triggered_by: 'push', started_at: '2026-11-29T10:00:00Z', completed_at: '2026-11-29T10:12:00Z' }, timing: { durationMs: 720000 }, source: { branch: 'main', commit: 'a'.repeat(40) },
      stages: [{ stage: 'SAST', result: 'PASSED', durationMs: 42000 }, { stage: 'Dependency', result: 'PASSED', durationMs: 95000 }, { stage: 'IaC', result: 'PASSED', durationMs: 8000 }, { stage: 'DAST', result: 'NOT_RUN' }, { stage: 'Promote', result: 'PASSED', durationMs: 150000 }],
      scans: { sast: { total_issues: 4, critical: 1 }, dependency: { critical: 0, high: 2, medium: 0, low: 0, unknown: 0 }, iac: { total_findings: 0 } }, findings: {}, counts: { bySeverity: { CRITICAL: 1, HIGH: 2 } }, gates: { staticPassed: true }, gateRules: { rules: [] }, engines: {}, kubernetes: {} });
    if (/^\/api\/deployment\/\d+\/history$/.test(p)) return json({ deployments: [] });
    if (/^\/api\/auto-deploy\/1\/status$/.test(p)) return json({ enabled: true, autoMode: true, ttlHours: 8, operatorReady: true, costCapSet: true, latestRun: { id: 40, status: 'NEEDS_FIX', gatesPassed: false, reason: 'needs fix' }, deployment: { id: 2, status: 'ACTIVE', architecture: 'web', estimatedHourlyCost: 0.034, expiresAt: new Date(Date.now() + 3 * 3600e3).toISOString(), liveUrl: null, liveUrlStatus: 'pending', health: { status: 'pending', checkedAt: null } }, sharedEnvironment: { status: 'running' },
      progress: { current: 'load_balancer', failed: false, detail: null, steps: [['plan', 'skipped'], ['checks', 'skipped'], ['apply', 'skipped'], ['platform', 'skipped'], ['deploy', 'done'], ['load_balancer', 'current']].map(([key, state]) => ({ key, state })) } });
    if (/^\/api\/auto-deploy\/\d+\/status$/.test(p)) return json({ error: 'not found' }, 404);
    if (p === '/api/monitoring/alerts') return json({ alerts });
    if (p === '/api/monitoring/stream') return route.fulfill({ status: 503, body: '' });
    if (p === '/api/monitoring/logs/stream') return route.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: `retry: 5000\n\nevent: logs\ndata: ${JSON.stringify({ lines: [{ ts: '2026-11-29T09:59:59Z', line: 'streamed line from SSE', labels: { source: 'k8s' } }] })}\n\n` });
    if (/^\/api\/monitoring\/alerts\/11$/.test(p) && req.method() === 'PATCH') { const b = JSON.parse(req.postData()); return json({ alert: { ...alerts[0], status: b.status, note: b.note || null, acknowledgedBy: 'fixture@example.test', acknowledgedAt: '2026-11-29T10:05:00Z' } }); }
    if (/^\/api\/monitoring\/alerts\/11\/context$/.test(p)) return json({ execution: null, logs: { lines: [{ ts: '2026-11-29T10:00:01Z', line: 'Back-off restarting failed container', labels: { source: 'k8s', namespace: 'cs-p-1' } }] } });
    if (p === '/api/monitoring/logs') { logCalls++; return json({ query: '{}', lines: Array.from({ length: logCalls }, (_, i) => ({ ts: new Date(Date.parse('2026-11-29T10:00:00Z') + i * 1000).toISOString(), line: `request ${i + 1} GET /health 200`, labels: { source: 'k8s', namespace: 'cs-p-1' } })) }); }
    if (/^\/api\/cluster\/projects\/1\/monitoring$/.test(p)) return json({ status: 'observed', cluster: 'eks', clusterType: 'AWS EKS', namespace: 'p1', observedAt: now(), metrics: { status: 'observed', nodes: [{ name: 'ip-10-0-1-5', cpuPercent: 40, memoryPercent: 70 }], pods: [] }, events: { app: [] }, alerts: { prometheus: { status: 'observed', project: [], cluster: [] } }, logs: { source: 'Loki' } });
    if (p === '/api/secrets/projects') return json({ projects: role === 'member' ? [{ id: 1, name: 'FIXTURE shop', role: 'member' }] : [{ id: 1, name: 'FIXTURE shop', role: 'owner' }, { id: 3, name: 'FIXTURE blog', role: 'owner' }] });
    if (/^\/api\/secrets\/projects\/\d+$/.test(p)) return json(secretsBody(role));
    if (/^\/api\/secrets\/projects\/1\/members$/.test(p) && req.method() === 'GET') return json({ projectId: 1, role, canManageMembers: role !== 'member', members: [{ userId: 7, name: 'Reader', email: role === 'member' ? null : 'reader@example.test', role: 'member', addedAt: '2026-11-20T00:00:00Z' }] });
    if (/^\/api\/secrets\/projects\/1\/db-creds\/rotate$/.test(p)) return role === 'member' ? json({ error: 'Read-only access' }, 403) : json({ projectId: 1, namespace: 'cloudsentinel-p-1', name: 'db-creds', cluster: 'eks', target: 'aws-secrets-manager', keysRotated: 2, restarted: ['p1-app'], versionId: 'v-123', rotatedAt: '2026-11-29T10:10:00Z', rotatedBy: 'fixture@example.test', role });
    if (p === '/api/monitoring/logs/status') return json({ status: 'unreachable', text: 'Loki is not reachable from the backend. Logs and log-based alerts are unavailable until it is.' });
    if (p === '/api/secrets/projects/1/secrets' && req.method() === 'POST') { const b = JSON.parse(req.postData()); return json({ projectId: 1, namespace: 'cloudsentinel-p-1', name: b.name, cluster: 'eks', target: b.target, keys: Object.keys(b.values).length, encryption: 'AWS Secrets Manager: encrypted with KMS', policy: b.rotationDays ? { rotationDays: b.rotationDays, expiresAt: b.expiresAt } : null, role }, 201); }
    if (p === '/api/cloud/projects/1/network') return json({ status: 'observed', projectId: 1, region: 'ap-south-1', environment: 'development', observedAt: now(), account: FAKE_ACCOUNT, vpc: { id: 'vpc-1', cidr: '10.0.0.0/16', state: 'available' }, subnets: [], internetGateways: [], routeTables: [], securityGroups: [{ id: 'sg-1', name: `arn:aws:iam::${FAKE_ACCOUNT}:role/x`, status: 'ok' }], flowLogs: [] });
    if (/^\/api\/cluster\/projects\/1\/kubernetes$/.test(p)) return json({ status: 'observed', cluster: 'eks', clusterType: 'AWS EKS', namespace: 'p1', observedAt: now(), counts: { pods: 1, running: 1, ready: 1, desiredReplicas: 1, readyReplicas: 1 }, deployments: [{ name: 'p1-app', desired: 1, ready: 1, available: 1 }], pods: [{ name: 'p1-app-1', phase: 'Running', ready: true, restarts: 0, images: ['ecr/p1:abc'] }], services: [{ name: 'p1-app', type: 'LoadBalancer', ports: [80], loadBalancer: 'pending' }], issues: [], policies: { status: 'observed', policies: [{ name: 'require-non-root', action: 'Enforce', ready: true }], results: [{ policy: 'require-non-root', pass: 2, fail: 0, warn: 0, error: 0, failures: [] }], compliance: { score: 100, pass: 2, fail: 0, warn: 0, error: 0, skip: 0 } } });
    return json({});
  });
  return { seen, logCalls: () => logCalls };
}

test('dashboard: one summary request; KPIs, open findings and deployment per project; navigation order; results in two clicks', async ({ page }) => {
  const { seen } = await setup(page);
  await page.goto('/dashboard');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  const nav = page.getByRole('complementary', { name: 'Main navigation' });
  await expect(nav.getByRole('link')).toHaveText(['Dashboard', 'Projects', 'CI/CD', 'Threat model', 'SAST', 'Dependency / SBOM', 'IaC', 'DAST', 'Kubernetes', 'Cloud', 'Monitoring', 'Secrets', 'Compliance', 'Settings']);
  await expect(page.getByText('64/100')).toBeVisible();
  const table = page.getByRole('table', { name: 'Project status' });
  await expect(table.getByRole('row', { name: /FIXTURE shop/ })).toContainText('Needs fix');
  await expect(table.getByRole('row', { name: /FIXTURE shop/ })).toContainText('Live URL pending');
  await expect(table.getByRole('row', { name: /FIXTURE shop/ })).toContainText('Critical2');
  await expect(table.getByRole('row', { name: /FIXTURE blog/ })).toContainText('Not deployed');
  expect(seen.filter((r) => /\/pipelines$|\/auto-deploy\//.test(r.path))).toHaveLength(0);
  expect(seen.filter((r) => r.path === '/api/projects/summary').length).toBeGreaterThan(0);
  await table.getByRole('row', { name: /FIXTURE shop/ }).getByRole('link', { name: 'SAST' }).click();
  await expect(page).toHaveURL(/\/projects\/1\/sast$/);
});

test('project choice is remembered across pages (including /findings); an id that is not the user\'s is ignored', async ({ page }) => {
  const { seen } = await setup(page);
  await page.goto('/cicd');
  await page.getByLabel('Project', { exact: true }).selectOption('3');
  await expect(page.getByText('No pipeline runs yet')).toBeVisible();
  await page.getByRole('link', { name: 'Secrets' }).click();
  await expect(page.getByLabel('Project', { exact: true })).toHaveValue('3');
  await expect.poll(() => seen.some((r) => r.path === '/api/secrets/projects/3')).toBeTruthy();
  await page.goto('/findings');
  await expect(page.getByLabel('Project', { exact: true })).toHaveValue('3');
  await expect.poll(() => seen.some((r) => r.path === '/api/governance/findings' && r.query.includes('project=3'))).toBeTruthy();
  await page.goto('/secrets?project=99');
  await expect(page.getByLabel('Project', { exact: true })).toHaveValue('3');
  expect(seen.some((r) => r.path.includes('/99'))).toBeFalsy();
});

test('CI/CD: timeline with duration and finding counts, NEEDS FIX with file, line, error and hint, live URL card', async ({ page }) => {
  await setup(page);
  await page.goto('/cicd?project=1');
  const timeline = page.getByRole('list', { name: 'Pipeline stages' });
  await expect(timeline.locator('[data-stage]')).toHaveCount(4);
  await expect(timeline.locator('[data-stage="SAST"]')).toContainText('42s');
  await expect(timeline.locator('[data-stage="SAST"]')).toContainText('4 (1 critical)');
  await expect(timeline.locator('[data-stage="DAST"]')).toContainText('Needs fix');
  await expect(page.getByRole('alert').filter({ hasText: 'NEEDS FIX' })).toContainText('Dockerfile line 1');
  await expect(page.getByRole('alert').filter({ hasText: 'NEEDS FIX' })).toContainText('How to fix: Use FROM.');
  await expect(page.getByText('Live URL pending (waiting for the load balancer)')).toBeVisible();
});

test('execution report: stage timeline with the Promote duration, KPIs and gates', async ({ page }) => {
  await setup(page);
  await page.goto('/projects/1/executions/40/report');
  await expect(page.getByRole('heading', { name: 'Run #40' })).toBeVisible();
  const timeline = page.getByRole('list', { name: 'Run stages' });
  await expect(timeline.locator('[data-stage="Promote"]')).toContainText('2 min 30 s');
  await expect(timeline.locator('[data-stage="SAST"]')).toContainText('Passed');
  await expect(page.getByText('Static security gate').locator('..').locator('..')).toContainText('Passed');
});

test('monitoring: critical highlighted, details, related logs, acknowledged by / at, SSE log stream with polling fallback', async ({ page }) => {
  const { seen, logCalls } = await setup(page);
  await page.goto('/monitoring');
  await expect(page.getByRole('alert').filter({ hasText: 'critical alert' })).toContainText('1 critical alert');
  const critical = page.locator('button[data-severity="CRITICAL"]');
  await expect(critical).toHaveClass(/row-critical/);
  await critical.click();
  await expect(page.getByText('Pod cs-p-1/app-1 (container web)')).toBeVisible();
  await expect(page.getByText('Back-off restarting failed container')).toBeVisible();
  await page.getByLabel('Response note').fill('Investigating the crash loop');
  await page.getByRole('button', { name: 'Acknowledge', exact: true }).click();
  await expect.poll(() => seen.some((r) => r.method === 'PATCH' && r.path === '/api/monitoring/alerts/11' && r.body.includes('ACKNOWLEDGED'))).toBeTruthy();
  await expect(page.getByRole('button', { name: 'Acknowledge', exact: true })).toHaveCount(0);
  await expect(page.getByText(/fixture@example\.test · /)).toBeVisible();
  const log = page.getByRole('log', { name: 'Live log stream' });
  await expect(log).toContainText('streamed line from SSE');
  expect(seen.some((r) => r.path === '/api/monitoring/logs/stream')).toBeTruthy();
  // the fixture stream ends, so the page falls back to polling and keeps updating without a refresh
  await expect.poll(() => logCalls(), { timeout: 12000 }).toBeGreaterThan(1);
  await expect(log).toContainText('request 2 GET /health 200', { timeout: 12000 });
});

test('secrets (owner): masked list, warnings, injection, hardcoded findings, real Rotate, members', async ({ page }) => {
  const { seen } = await setup(page);
  await page.goto('/secrets?project=1');
  await expect(page.getByLabel('masked value')).toHaveText('••••••••');
  await expect(page.getByRole('alert').filter({ hasText: 'Needs attention' })).toContainText('db-creds: Expires in 3 days');
  await expect(page.getByRole('table', { name: 'Secret injection' })).toContainText('db-creds');
  await expect(page.getByRole('table', { name: 'Hardcoded secrets' })).toContainText('Hardcoded password');
  await expect(page.getByRole('table', { name: 'Members' })).toContainText('reader@example.test');
  await expect(page.getByRole('button', { name: 'Edit policy' })).toBeVisible();
  await page.getByRole('button', { name: 'Rotate' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Rotate now' }).click();
  await expect(page.getByRole('dialog')).toContainText('Rotated');
  await expect(page.getByRole('dialog')).toContainText('AWS Secrets Manager (version v-123)');
  await expect(page.getByRole('dialog')).toContainText('Restarted: p1-app');
  expect(seen.some((r) => r.method === 'POST' && r.path === '/api/secrets/projects/1/db-creds/rotate')).toBeTruthy();
  await page.getByRole('button', { name: 'Close' }).click();
});

test('secrets (read-only member): shared project listed, values masked, no Rotate / policy / member actions', async ({ page }) => {
  await setup(page, { role: 'member' });
  await page.goto('/secrets');
  await expect(page.getByLabel('Project', { exact: true })).toContainText('FIXTURE shop (shared, read-only)');
  await expect(page.getByLabel('masked value')).toHaveText('••••••••');
  await expect(page.getByText('Read-only member', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: /Rotate|Edit policy|Set policy|Add member|Remove/ })).toHaveCount(0);
  await expect(page.getByRole('table', { name: 'Members' })).not.toContainText('@');
});

test('projects and project details: real status from the summary; opening a project remembers it', async ({ page }) => {
  await setup(page);
  await page.goto('/projects');
  const row = page.getByRole('table', { name: 'Projects' }).getByRole('row', { name: /FIXTURE shop/ });
  await expect(row).toContainText('Python · Flask');
  await expect(row).toContainText('Needs fix');
  await expect(row).toContainText('Running on EKS');
  await row.getByRole('link', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/projects\/1$/);
  await expect(page.getByRole('heading', { name: 'FIXTURE shop' })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Scan history' })).toContainText('SAST');
  await expect(page.getByRole('table', { name: 'Recent runs' })).toContainText('#40');
  await page.getByRole('link', { name: 'Kubernetes', exact: true }).first().click();
  await expect(page.getByLabel('Project', { exact: true })).toHaveValue('1');
});

test('kubernetes on EKS: pods, Kyverno, load balancer pending, TTL countdown and Destroy for the owner', async ({ page }) => {
  await setup(page);
  await page.goto('/kubernetes?project=1');
  // The KPI card: "Load balancer" also appears in the deployment steps once the auto-deploy status loads.
  await expect(page.locator('.kpi').filter({ hasText: 'Load balancer' })).toContainText('Pending');
  await expect(page.getByRole('table', { name: 'Pods' })).toContainText('p1-app-1');
  await expect(page.getByText('Kubernetes compliance score')).toBeVisible();
  await expect(page.getByText(/Auto-destroy: .*\(\d+ h \d+ min\)/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Destroy my deployment' })).toBeVisible();
  await expect(page.getByText('PENDING_EVIDENCE')).toHaveCount(0);
});

test('mobile: pages fit the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await setup(page);
  for (const path of ['/dashboard', '/projects', '/projects/1', '/monitoring', '/secrets?project=1', '/projects/1/executions/40/report']) {
    await page.goto(path);
    await expect(page.locator('h1')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), path).toBeTruthy();
  }
});

test('secrets: Add secret stores it once and never shows the value again', async ({ page }) => {
  const { seen } = await setup(page);
  await page.goto('/secrets?project=1');
  await page.getByRole('button', { name: 'Add secret' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Secret name').fill('payments-api');
  await dialog.getByLabel('Key 1').fill('API_KEY');
  await dialog.getByLabel('Value 1').fill('fixture-value-123');
  await expect(dialog.getByLabel('Value 1')).toHaveAttribute('type', 'password');
  await expect(dialog.locator('[data-encryption]')).toContainText('encrypted with KMS');
  await dialog.getByLabel('Rotation days').fill('30');
  await dialog.getByRole('button', { name: 'Save secret' }).click();
  await expect(page.getByRole('dialog')).toContainText('The value is never shown again');
  await expect(page.getByRole('dialog')).not.toContainText('fixture-value-123');
  const post = seen.find((r) => r.method === 'POST' && r.path === '/api/secrets/projects/1/secrets');
  expect(JSON.parse(post.body)).toMatchObject({ name: 'payments-api', target: 'aws-secrets-manager', rotationDays: 30, values: { API_KEY: 'fixture-value-123' } });
});

test('cloud: deployment and live URL on top, admin detail collapsed, no AWS account ID on screen', async ({ page }) => {
  await setup(page);
  await page.goto('/cloud?project=1');
  await expect(page.getByRole('heading', { name: 'EKS deployment' })).toBeVisible();
  const advanced = page.locator('details[data-advanced]');
  await expect(advanced).not.toHaveAttribute('open', '');
  await advanced.locator('summary').click();
  await expect(page.getByText('Project 1 AWS Network')).toBeVisible();
  expect(await page.content()).not.toContain(FAKE_ACCOUNT);
});

test('monitoring: Loki unreachable is stated plainly, without environment variable names', async ({ page }) => {
  await setup(page);
  await page.goto('/monitoring');
  await expect(page.getByRole('alert').filter({ hasText: 'Loki' })).toContainText('Loki is not reachable from the backend');
  await expect(page.getByText(/LOKI_URL/)).toHaveCount(0);
});

test('deployment steps: Cloud and CI/CD pages list plan, checks, apply, platform install, deploy and load balancer with the current step', async ({ page }) => {
  await setup(page);
  for (const path of ['/cloud?project=1', '/cicd?project=1']) {
    await page.goto(path);
    const list = page.getByRole('list', { name: 'Deployment steps' });
    await expect(list).toBeVisible();
    await expect(list.getByRole('listitem')).toHaveText([/Plan/, /Checks \(Trivy, plan policy, cost cap\)/, /Apply/, /Platform install/, /Deploy the app/, /Waiting for load balancer/]);
    await expect(list.locator('[aria-current="step"]')).toHaveText(/Waiting for load balancer\s*in progress/);
    await expect(page.getByText('Now: Waiting for load balancer (step 2 of 2)')).toBeVisible();
    await expect(list.getByRole('listitem').first()).toContainText('not needed (shared environment already running)');
  }
});

test('secrets: a members answer without a list shows the empty state instead of crashing the page', async ({ page }) => {
  const errors = []; page.on('pageerror', (e) => errors.push(e.message));
  await setup(page); // the fixture answers /api/secrets/projects/3/members with {} (no members list)
  await page.goto('/secrets?project=3');
  await expect(page.getByText(/No members: only you/)).toBeVisible();
  await expect(page.getByText('could not be displayed')).toHaveCount(0);
  expect(errors).toEqual([]);
});
