// Redesigned pages in a real browser with explicit API fixtures (never imported by application code).
import { test, expect } from '@playwright/test';

const projects = [{ id: 1, name: 'FIXTURE shop' }, { id: 3, name: 'FIXTURE blog' }];
const summary = { total: 9, bySeverity: [{ name: 'CRITICAL', value: 2 }, { name: 'HIGH', value: 3 }, { name: 'MEDIUM', value: 4 }], bySource: [{ name: 'SAST', value: 9 }], byStatus: [{ name: 'OPEN', value: 9 }], score: { value: 64, assessedSlots: 3, totalSlots: 5 }, recentScans: [], compliance: null };
const now = () => new Date().toISOString();
const alerts = [
  { id: 11, rule: 'k8s_pod_restart_loop', severity: 'CRITICAL', status: 'OPEN', source: 'k8s', project_id: 1, created_at: '2026-11-29T10:00:00Z', details: { namespace: 'cs-p-1', pod: 'app-1', container: 'web', restarts: 9, description: 'Pod restarted 9 times' } },
  { id: 12, rule: 'failed_login_burst', severity: 'HIGH', status: 'OPEN', source: 'backend', created_at: '2026-11-29T09:00:00Z', details: { count: 12, ip: '10.0.0.5' } },
];

async function setup(page) {
  const seen = []; let logCalls = 0;
  await page.addInitScript(() => localStorage.setItem('cloudsentinel_token', 'browser-fixture-only'));
  await page.route('**/api/**', async (route) => {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    seen.push({ path: p, query: url.search, method: req.method(), body: req.postData() });
    const json = (body, status = 200) => route.fulfill({ status, json: body });
    if (p === '/api/auth/me') return json({ user: { id: 1, fullName: 'Fixture user' } });
    if (p === '/api/projects') return json({ projects });
    if (p === '/api/governance/sync') return json({ sources: [] });
    if (p === '/api/governance/summary') return json(summary);
    if (p === '/api/governance/findings') return json({ findings: url.searchParams.get('search') === 'CWE-798' ? [{ id: 5, source: 'SAST', title: 'Hardcoded password', identity: 'ml:hardcoded:CWE-798', severity: 'HIGH', status: 'OPEN', location: 'app/config.py:4', references_json: ['CWE-798'] }] : [], total: 0, page: 1, pageSize: 100 });
    if (/^\/api\/projects\/\d+\/pipelines$/.test(p)) return json({ pipelines: p.includes('/1/') ? [{ id: 40, status: 'NEEDS_FIX', triggered_by: 'push', started_at: '2026-11-29T10:00:00Z', stages_completed: 'SAST,Dependency,IaC', failure_reason: 'Needs fix: 1 problem', needs_fix: { problems: [{ file: 'Dockerfile', line: 1, error: 'unknown instruction: FORM', hint: 'Use FROM.' }] } }] : [] });
    if (/^\/api\/reports\/projects\/1\/executions\/40$/.test(p)) return json({ stages: [{ stage: 'SAST', result: 'PASSED', durationMs: 42000 }, { stage: 'Dependency', result: 'PASSED', durationMs: 95000 }, { stage: 'IaC', result: 'PASSED', durationMs: 8000 }, { stage: 'DAST', result: 'NOT_RUN' }], scans: { sast: { total_issues: 4, critical: 1 }, dependency: { critical: 0, high: 2, medium: 0, low: 0, unknown: 0 }, iac: { total_findings: 0 } } });
    if (/^\/api\/deployment\/\d+\/history$/.test(p)) return json({ deployments: [] });
    if (/^\/api\/auto-deploy\/1\/status$/.test(p)) return json({ enabled: true, autoMode: true, ttlHours: 8, operatorReady: true, costCapSet: true, latestRun: { id: 40, status: 'NEEDS_FIX', gatesPassed: false, reason: 'needs fix' }, deployment: { id: 2, status: 'ACTIVE', architecture: 'web', estimatedHourlyCost: 0.034, expiresAt: new Date(Date.now() + 3 * 3600e3).toISOString(), liveUrl: null, liveUrlStatus: 'pending', health: { status: 'pending', checkedAt: null } }, sharedEnvironment: { status: 'running' } });
    if (/^\/api\/auto-deploy\/\d+\/status$/.test(p)) return json({ error: 'not found' }, 404);
    if (p === '/api/monitoring/alerts') return json({ alerts });
    if (p === '/api/monitoring/stream') return route.fulfill({ status: 503, body: '' });
    if (/^\/api\/monitoring\/alerts\/11$/.test(p) && req.method() === 'PATCH') { const b = JSON.parse(req.postData()); return json({ alert: { ...alerts[0], status: b.status, note: b.note || null } }); }
    if (/^\/api\/monitoring\/alerts\/11\/context$/.test(p)) return json({ execution: null, logs: { lines: [{ ts: '2026-11-29T10:00:01Z', line: 'Back-off restarting failed container', labels: { source: 'k8s', namespace: 'cs-p-1' } }] } });
    if (p === '/api/monitoring/logs') { logCalls++; return json({ query: '{}', lines: Array.from({ length: logCalls }, (_, i) => ({ ts: new Date(Date.parse('2026-11-29T10:00:00Z') + i * 1000).toISOString(), line: `request ${i + 1} GET /health 200`, labels: { source: 'k8s', namespace: 'cs-p-1' } })) }); }
    if (/^\/api\/cluster\/projects\/1\/monitoring$/.test(p)) return json({ status: 'observed', cluster: 'eks', clusterType: 'AWS EKS', namespace: 'p1', observedAt: now(), metrics: { status: 'observed', nodes: [{ name: 'ip-10-0-1-5', cpuPercent: 40, memoryPercent: 70 }], pods: [] }, events: { app: [] }, alerts: { prometheus: { status: 'observed', project: [], cluster: [] } }, logs: { source: 'Loki' } });
    if (/^\/api\/cluster\/projects\/\d+\/secrets$/.test(p)) return json({ status: 'observed', cluster: 'minikube', clusterType: 'Local Minikube', context: 'minikube', role: 'owner', canEditPolicies: true, policiesAvailable: true, expiryWarnDays: 14, observedAt: now(), namespaces: ['cs-p-1'], rotation: { available: false, text: 'External Secrets Operator is not installed on minikube.', command: 'npm run rotate:secret' },
      secrets: [{ namespace: 'cs-p-1', name: 'db-creds', type: 'Opaque', source: 'kubectl', keysCount: 2, value: '••••••••', ageDays: 40, lastChangedAt: '2026-10-20T00:00:00Z', rotation: { status: 'OVERDUE', text: 'Rotation overdue by 10 days' }, expiry: { status: 'EXPIRING_SOON', text: 'Expires in 3 days' }, policy: { rotationDays: 30, expiresAt: '2026-12-02' } }] });
    if (/^\/api\/cluster\/projects\/1\/kubernetes$/.test(p)) return json({ status: 'observed', cluster: 'eks', clusterType: 'AWS EKS', namespace: 'p1', observedAt: now(), counts: { pods: 1, running: 1, ready: 1, desiredReplicas: 1, readyReplicas: 1 }, deployments: [{ name: 'p1-app', desired: 1, ready: 1, available: 1 }], pods: [{ name: 'p1-app-1', phase: 'Running', ready: true, restarts: 0, images: ['ecr/p1:abc'] }], services: [{ name: 'p1-app', type: 'LoadBalancer', ports: [80], loadBalancer: 'pending' }], issues: [], policies: { status: 'observed', policies: [{ name: 'require-non-root', action: 'Enforce', ready: true }], results: [{ policy: 'require-non-root', pass: 2, fail: 0, warn: 0, error: 0, failures: [] }], compliance: { score: 100, pass: 2, fail: 0, warn: 0, error: 0, skip: 0 } } });
    return json({});
  });
  return { seen, logCalls: () => logCalls };
}

test('dashboard: KPIs, latest runs and per-project status from the API; navigation in the decided order; results in two clicks', async ({ page }) => {
  await setup(page);
  await page.goto('/dashboard');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  const nav = page.getByRole('complementary', { name: 'Main navigation' });
  await expect(nav.getByRole('link')).toHaveText(['Dashboard', 'Projects', 'CI/CD', 'SAST', 'Dependency / SBOM', 'IaC', 'DAST', 'Kubernetes', 'Cloud', 'Monitoring', 'Secrets', 'Compliance', 'Settings']);
  await expect(page.getByText('64/100')).toBeVisible();
  const table = page.getByRole('table', { name: 'Project status' });
  await expect(table.getByRole('row', { name: /FIXTURE shop/ })).toContainText('Needs fix');
  await expect(table.getByRole('row', { name: /FIXTURE shop/ })).toContainText('Live URL pending');
  await expect(table.getByRole('row', { name: /FIXTURE blog/ })).toContainText('Auto deploy off');
  await table.getByRole('row', { name: /FIXTURE shop/ }).getByRole('link', { name: 'SAST' }).click();
  await expect(page).toHaveURL(/\/projects\/1\/sast$/);
});

test('project choice is remembered across pages; an id that is not one of the user\'s projects is ignored', async ({ page }) => {
  const { seen } = await setup(page);
  await page.goto('/cicd');
  await page.getByLabel('Project', { exact: true }).selectOption('3');
  await expect(page.getByText('No pipeline runs yet')).toBeVisible();
  await page.getByRole('link', { name: 'Secrets' }).click();
  await expect(page.getByLabel('Project', { exact: true })).toHaveValue('3');
  await expect.poll(() => seen.some((r) => r.path === '/api/cluster/projects/3/secrets')).toBeTruthy();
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

test('monitoring: critical highlighted, details, related logs, acknowledge, and a log stream that updates without refresh', async ({ page }) => {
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
  const before = logCalls();
  await expect(page.getByRole('log', { name: 'Live log stream' })).toContainText('request 1 GET /health 200');
  await expect.poll(() => logCalls(), { timeout: 12000 }).toBeGreaterThan(before);
  await expect(page.getByRole('log', { name: 'Live log stream' })).toContainText('request 2 GET /health 200', { timeout: 12000 });
});

test('secrets: masked list, warnings before expiry, hardcoded findings, policy actions for the owner, injection not reported', async ({ page }) => {
  await setup(page);
  await page.goto('/secrets?project=1');
  await expect(page.getByLabel('masked value')).toHaveText('••••••••');
  await expect(page.getByRole('alert').filter({ hasText: 'Needs attention' })).toContainText('db-creds: Expires in 3 days');
  await expect(page.getByRole('table', { name: 'Hardcoded secrets' })).toContainText('Hardcoded password');
  await expect(page.getByRole('button', { name: 'Edit policy' })).toBeVisible();
  await page.getByRole('button', { name: 'Rotate' }).click();
  await expect(page.getByRole('dialog')).toContainText('npm run rotate:secret');
  await page.getByRole('button', { name: 'Close' }).click();
  await expect(page.getByText('Not reported by the API')).toBeVisible();
});

test('kubernetes on EKS: pods, Kyverno, load balancer pending, TTL countdown and Destroy for the owner', async ({ page }) => {
  await setup(page);
  await page.goto('/kubernetes?project=1');
  await expect(page.getByText('Load balancer').locator('..').locator('..')).toContainText('Pending');
  await expect(page.getByRole('table', { name: 'Pods' })).toContainText('p1-app-1');
  await expect(page.getByText('Kubernetes compliance score')).toBeVisible();
  await expect(page.getByText(/Auto-destroy: .*\(\d+ h \d+ min\)/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Destroy my deployment' })).toBeVisible();
  await expect(page.getByText('PENDING_EVIDENCE')).toHaveCount(0);
});

test('mobile: dashboard and monitoring fit the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await setup(page);
  for (const path of ['/dashboard', '/monitoring', '/secrets?project=1']) {
    await page.goto(path);
    await expect(page.locator('h1')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), path).toBeTruthy();
  }
});
