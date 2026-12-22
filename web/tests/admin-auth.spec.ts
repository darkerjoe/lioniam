import { expect, test } from '@playwright/test';
import { assertAdminTokenNotPersisted } from './admin-test-helpers';

const adminBase = 'http://127.0.0.1:5180';

test('管理后台通过 iam-admin PKCE 登录并显示当前用户', async ({ page }) => {
  await page.route('**/oauth2/authorize**', async (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get('client_id')).toBe('test-admin-client');
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toBeTruthy();
    expect(url.searchParams.get('scope')).toContain('iam.admin');
    const redirectURI = url.searchParams.get('redirect_uri');
    const state = url.searchParams.get('state') ?? '';
    if (!redirectURI) {
      throw new Error('missing redirect_uri');
    }
    await route.fulfill({
      status: 302,
      headers: { Location: `${redirectURI}?code=test-code&state=${encodeURIComponent(state)}` },
    });
  });

  let tokenRequest = new URLSearchParams();
  await page.route('**/oauth2/token', async (route) => {
    expect(route.request().method()).toBe('POST');
    tokenRequest = new URLSearchParams(route.request().postData() ?? '');
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        access_token: 'test-access-token',
        token_type: 'Bearer',
        expires_in: 600,
        scope: 'openid profile iam.runtime iam.admin',
      }),
    });
  });

  await page.route('**/oauth2/userinfo', async (route) => {
    expect(route.request().headers()['authorization']).toBe('Bearer test-access-token');
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        sub: 'admin-1',
        name: 'E2E Admin',
        email: 'e2e@example.com',
        email_verified: true,
      }),
    });
  });

  await page.route('**/v1/admin/**', async (route) => {
    const url = new URL(route.request().url());
    expect(route.request().headers()['authorization']).toBe('Bearer test-access-token');
    const envelope = (data: unknown, meta?: unknown) => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ code: 0, message: 'ok', data, meta }),
    });
    if (url.pathname === '/v1/admin/me') {
      await envelope({
        user_id: 'admin-1',
        display_name: 'E2E Admin',
        platform_admin: true,
        tenants: [{ tenant_id: 'tenant-1', name: 'E2E Tenant', permissions: ['iam.role.manage', 'iam.audit.read'] }],
      });
      return;
    }
    if (url.pathname === '/v1/admin/users' || url.pathname === '/v1/admin/tenants' || url.pathname === '/v1/admin/applications') {
      await envelope([], { page: 1, size: 1, total: 0, pages: 0 });
      return;
    }
    if (url.pathname === '/v1/admin/registration-requests') {
      await envelope([], { page: 1, size: 1, total: 0, pages: 0 });
      return;
    }
    await envelope([]);
  });

  await page.goto(`${adminBase}/admin/dashboard`);
  await expect(page).toHaveTitle('LionIAM 管理后台', { timeout: 15_000 });
  await expect(page.getByText('管理总览')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole('banner').getByText('E2E Admin')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText('管理员上下文')).toBeVisible({ timeout: 15_000 });
  await assertAdminTokenNotPersisted(page);
  expect(tokenRequest.get('grant_type')).toBe('authorization_code');
  expect(tokenRequest.get('client_id')).toBe('test-admin-client');
  expect(tokenRequest.get('code')).toBe('test-code');
  expect(tokenRequest.get('code_verifier')).toBeTruthy();
});
