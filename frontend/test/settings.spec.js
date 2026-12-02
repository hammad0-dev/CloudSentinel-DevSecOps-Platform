// Account settings in a real browser with explicit API fixtures (never imported by application code).
import { test, expect } from '@playwright/test';

const baseUser = { id: 1, fullName: 'Ayesha Khan', email: 'ayesha.fixture@gmail.com', jobTitle: 'Developer', company: 'COMSATS', location: 'Islamabad', timezone: 'Asia/Karachi', authProvider: 'password', passwordLogin: true, notifyPipelineStatus: true };
const notifications = (enabled = true, delivery = 'outbox') => ({
  recipient: 'ayesha.fixture@gmail.com', delivery, autoDeployEnabled: true,
  optional: [{ id: 'notifyPipelineStatus', label: 'Pipeline results', description: 'After every pipeline run.', enabled }],
  always: [{ label: 'Password reset links', description: 'Only when you ask.' }, { label: 'Auto-destroy warning', description: '30 minutes before.' }],
});

async function setup(page, { user = baseUser, profile, changePassword } = {}) {
  const seen = [];
  let current = { ...user };
  await page.addInitScript(() => localStorage.setItem('cloudsentinel_token', 'browser-fixture-only'));
  await page.route('**/api/**', async (route) => {
    const req = route.request(), p = new URL(req.url()).pathname, method = req.method();
    const body = req.postData() ? JSON.parse(req.postData()) : null;
    seen.push({ path: p, method, body });
    const json = (b, status = 200) => route.fulfill({ status, json: b });
    if (p === '/api/auth/me') return json({ user: current });
    if (p === '/api/auth/profile' && method === 'PATCH') {
      if (profile) return profile(route, body);
      current = { ...current, ...body };
      return json({ user: current });
    }
    if (p === '/api/auth/change-password') return changePassword ? changePassword(route, body) : json({ success: true });
    if (p === '/api/auth/notifications') return json(notifications(current.notifyPipelineStatus));
    return json({});
  });
  return seen;
}

test('only Profile, Security and Notifications; no team, billing, API keys, 2FA or device list', async ({ page }) => {
  await setup(page);
  await page.goto('/settings');
  await expect(page.getByRole('heading', { name: 'Account settings' })).toBeVisible();
  await expect(page.getByRole('tab')).toHaveText(['Profile', 'Security', 'Notifications']);
  for (const fake of [/Team/, /Billing/, /API Keys/, /Invite/, /John Doe/, /Pro Plan/, /Two-Factor|2FA/, /Chrome on Windows/, /Slack/]) await expect(page.getByText(fake)).toHaveCount(0);
  await page.getByRole('tab', { name: 'Security' }).click();
  await expect(page.getByText(/Two-Factor|2FA|Revoke/)).toHaveCount(0);
});

test('profile: Save changes stays disabled until something changes; saves only the changed fields and updates the sidebar name', async ({ page }) => {
  const seen = await setup(page);
  await page.goto('/settings');
  const save = page.getByRole('button', { name: 'Save changes' });
  await expect(page.getByLabel('Email')).toHaveValue('ayesha.fixture@gmail.com');
  await expect(page.getByLabel('Email')).toHaveAttribute('readonly', '');
  await expect(page.getByText(/Created with email and password/)).toBeVisible();
  await expect(save).toBeDisabled();
  await page.getByLabel('Full name').fill('Ayesha K. Khan');
  await page.getByLabel('Timezone').selectOption('Europe/London');
  await expect(save).toBeEnabled();
  await save.click();
  await expect(page.getByText('Profile saved')).toBeVisible();
  const patch = seen.find((r) => r.path === '/api/auth/profile');
  expect(patch.body).toEqual({ fullName: 'Ayesha K. Khan', timezone: 'Europe/London' });
  await expect(page.locator('aside, nav').getByText('Ayesha K. Khan').first()).toBeVisible();
  await expect(save).toBeDisabled();
});

test('profile: a refused field is shown next to that field; the full name is required', async ({ page }) => {
  await setup(page, { profile: (route) => route.fulfill({ status: 400, json: { error: 'Some fields are not valid', fields: { company: 'At most 100 characters' } } }) });
  await page.goto('/settings');
  await page.getByLabel('Full name').fill('');
  await expect(page.getByText('Required')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Save changes' })).toBeDisabled();
  await page.getByLabel('Full name').fill('Ayesha Khan');
  await page.getByLabel('Company').fill('Changed');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('At most 100 characters')).toBeVisible();
});

test('security: checklist, mismatch, wrong current password inline, then success clears the form', async ({ page }) => {
  let calls = 0;
  const seen = await setup(page, { changePassword: (route) => (++calls === 1 ? route.fulfill({ status: 400, json: { error: 'Current password is incorrect', field: 'currentPassword' } }) : route.fulfill({ json: { success: true } })) });
  await page.goto('/settings?tab=security');
  const submit = page.getByRole('button', { name: 'Change password' });
  await expect(submit).toBeDisabled();
  await page.getByLabel('Current password').fill('Wrong#Pass9');
  await page.getByLabel('New password', { exact: true }).fill('weak');
  await expect(page.getByRole('list', { name: 'Password requirements' })).toContainText('At least 8 characters (not met)');
  await page.getByLabel('New password', { exact: true }).fill('Next#Pass2');
  await page.getByLabel('Confirm new password').fill('Next#Pass3');
  await expect(page.getByText('Passwords do not match')).toBeVisible();
  await expect(submit).toBeDisabled();
  await page.getByLabel('Confirm new password').fill('Next#Pass2');
  await submit.click();
  await expect(page.getByText('Current password is incorrect')).toBeVisible();
  await expect(page).toHaveURL(/\/settings/, 'a wrong current password does not log the user out');
  await page.getByLabel('Current password').fill('Start#Pass1');
  await submit.click();
  await expect(page.getByText('Password changed')).toBeVisible();
  await expect(page.getByLabel('Current password')).toHaveValue('');
  expect(seen.filter((r) => r.path === '/api/auth/change-password').at(-1).body).toEqual({ currentPassword: 'Start#Pass1', newPassword: 'Next#Pass2' });
});

test('security: a Google account without a password is pointed to Forgot password, with no form', async ({ page }) => {
  await setup(page, { user: { ...baseUser, authProvider: 'google', passwordLogin: false } });
  await page.goto('/settings?tab=security');
  await expect(page.getByTestId('google-only')).toContainText('You sign in with Google');
  await expect(page.getByLabel('Current password')).toHaveCount(0);
  await page.getByRole('tab', { name: 'Profile' }).click();
  await expect(page.getByText(/Created with Google sign-in/)).toBeVisible();
});

test('security: Log out signs out and returns to the login page', async ({ page }) => {
  await setup(page);
  await page.goto('/settings?tab=security');
  await page.getByRole('main').getByRole('button', { name: 'Log out' }).click();
  await expect(page).toHaveURL(/\/login$/);
  expect(await page.evaluate(() => localStorage.getItem('cloudsentinel_token'))).toBeNull();
});

test('notifications: recipient and delivery, the pipeline results toggle saves, the rest is always on', async ({ page }) => {
  const seen = await setup(page);
  await page.goto('/settings?tab=notifications');
  await expect(page.getByText('ayesha.fixture@gmail.com')).toBeVisible();
  await expect(page.getByText(/no SMTP settings/)).toBeVisible();
  const toggle = page.getByRole('switch', { name: 'Pipeline results' });
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  await expect(page.getByText('Pipeline results: off')).toBeVisible();
  expect(seen.find((r) => r.path === '/api/auth/profile').body).toEqual({ notifyPipelineStatus: false });
  await expect(page.getByText('Always on')).toHaveCount(2);
  await expect(page.getByRole('switch')).toHaveCount(1);
});

test('notifications: a failed save puts the toggle back and says so', async ({ page }) => {
  await setup(page, { profile: (route) => route.fulfill({ status: 503, json: { error: 'Account settings need database migration 032.' } }) });
  await page.goto('/settings?tab=notifications');
  const toggle = page.getByRole('switch', { name: 'Pipeline results' });
  await toggle.click();
  await expect(page.getByText('Account settings need database migration 032.')).toBeVisible();
  await expect(toggle).toBeChecked();
});

test('mobile: settings fit 390px and the tabs stay reachable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await setup(page);
  for (const tab of ['', '?tab=security', '?tab=notifications']) {
    await page.goto(`/settings${tab}`);
    await expect(page.getByRole('tab', { name: 'Notifications' })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
  }
});

test('reset password: the same checklist; the button waits for a valid matching password; server problems are shown', async ({ page }) => {
  const sent = [];
  await page.route('**/api/auth/reset-password', (route) => {
    sent.push(JSON.parse(route.request().postData()));
    return sent.length === 1
      ? route.fulfill({ status: 400, json: { error: 'The password does not meet the requirements', problems: ['At most 72 bytes'] } })
      : route.fulfill({ json: { success: true } });
  });
  await page.goto('/reset-password?token=fixture-token');
  const submit = page.getByRole('button', { name: 'Reset password' });
  await expect(page.getByRole('list', { name: 'Password requirements' }).getByRole('listitem')).toHaveCount(5);
  await page.getByLabel('New password', { exact: true }).fill('weak');
  await expect(page.getByRole('list', { name: 'Password requirements' })).toContainText('One uppercase letter (A–Z) (not met)');
  await expect(submit).toBeDisabled();
  await page.getByLabel('New password', { exact: true }).fill('Reset#Pass3');
  await page.getByLabel('Confirm password', { exact: true }).fill('Reset#Pass4');
  await expect(page.getByText('Passwords do not match')).toBeVisible();
  await expect(submit).toBeDisabled();
  await page.getByLabel('Confirm password', { exact: true }).fill('Reset#Pass3');
  await submit.click();
  await expect(page.getByRole('alert')).toContainText('At most 72 bytes');
  await submit.click();
  await expect(page.getByText('Password reset successful.')).toBeVisible();
  expect(sent.at(-1)).toEqual({ token: 'fixture-token', password: 'Reset#Pass3' });
});

test('reset password: a link without a token says so and cannot submit', async ({ page }) => {
  await page.goto('/reset-password');
  await expect(page.getByRole('alert')).toContainText('missing its token');
  await page.getByLabel('New password', { exact: true }).fill('Reset#Pass3');
  await page.getByLabel('Confirm password', { exact: true }).fill('Reset#Pass3');
  await expect(page.getByRole('button', { name: 'Reset password' })).toBeDisabled();
});

