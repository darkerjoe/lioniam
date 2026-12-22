import { expect, type Page } from '@playwright/test';

export async function assertAdminTokenNotPersisted(page: Page) {
  const storage = await page.evaluate(() => ({
    local: Object.values(localStorage),
    session: Object.values(sessionStorage),
    cookies: document.cookie,
  }));
  expect(JSON.stringify(storage)).not.toContain('test-access-token');
}

export async function mockAdminOAuth(page: Page) {
  await page.route('**/oauth2/authorize**', async (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get('client_id')).toBe('test-admin-client');
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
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

  await page.route('**/oauth2/token', async (route) => {
    expect(route.request().method()).toBe('POST');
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
}
