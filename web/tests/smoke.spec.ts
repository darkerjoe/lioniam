import { expect, test } from '@playwright/test';

const authBase = 'http://127.0.0.1:5182';
const csrfToken = 'test-csrf-token';

async function mockSession(page: import('@playwright/test').Page) {
  await page.route('**/v1/auth/session', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: { authenticated: false, csrf_token: csrfToken },
        trace_id: 'test-trace',
      }),
    });
  });
}

test('认证前端骨架可打开登录页', async ({ page }) => {
  await page.goto(`${authBase}/auth/login`);
  await expect(page).toHaveTitle('LionIAM 登录');
  await expect(page.getByPlaceholder('邮箱或用户名')).toBeVisible();
  await expect(page.getByRole('button', { name: /登\s*录/ })).toBeVisible();
});

test('认证前端登录提交 CSRF 并显示登录成功', async ({ page }) => {
  await mockSession(page);
  let loginBody: Record<string, unknown> = {};
  let csrfHeader = '';
  await page.route('**/v1/auth/password/login', async (route) => {
    loginBody = route.request().postDataJSON() as Record<string, unknown>;
    csrfHeader = route.request().headers()['x-csrf-token'] ?? '';
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: {
          user: { id: 'user-1', display_name: 'Alice', email: 'alice@example.com' },
          redirect_to: null,
        },
      }),
    });
  });

  await page.goto(`${authBase}/auth/login`);
  await page.getByPlaceholder('邮箱或用户名').fill('alice@example.com');
  await page.getByPlaceholder('密码').fill('correct horse battery staple');
  await page.getByRole('button', { name: /登\s*录/ }).click();

  await expect(page.getByText('已登录', { exact: true })).toBeVisible();
  expect(csrfHeader).toBe(csrfToken);
  expect(loginBody.identifier).toBe('alice@example.com');
  expect(loginBody.password).toBe('correct horse battery staple');
});

test('认证前端展示授权应用品牌', async ({ page }) => {
  await page.route('**/v1/auth/flow**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: {
          request_id: '019b0000-0000-7000-8000-000000000999',
          app: {
            app_id: '019b0000-0000-7000-8000-000000001001',
            slug: 'demo',
            name: 'Demo App',
            branding: { display_name: 'Demo Brand', primary_color: '#123456' },
          },
          scopes: ['openid', 'profile'],
          logged_in: false,
          expires_at: '2026-12-31T00:00:00Z',
        },
      }),
    });
  });

  await page.goto(`${authBase}/auth/login?request_id=019b0000-0000-7000-8000-000000000999`);
  await expect(page.getByText('登录到 Demo Brand')).toBeVisible();
});

test('账号安全页展示微信与邮箱绑定入口', async ({ page }) => {
  await page.route('**/v1/auth/session', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: {
          authenticated: true,
          csrf_token: csrfToken,
          user: { id: 'user-1', display_name: 'WeChat User', email: '' },
        },
      }),
    });
  });
  await page.route('**/v1/auth/account/authenticators', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: {
          items: [{ id: 'auth-1', method: 'password', driver: 'password', identifier: 'user-1', status: 'active', created_at: '2026-01-01T00:00:00Z' }],
        },
      }),
    });
  });

  await page.goto(`${authBase}/auth/account`);
  await expect(page.getByText('绑定微信', { exact: true })).toBeVisible();
  await expect(page.getByText('使用微信授权绑定')).toBeVisible();
  await expect(page.getByText('绑定邮箱', { exact: true })).toBeVisible();
});

test('认证前端将授权应用品牌作为文本渲染', async ({ page }) => {
  const maliciousBrand = '<img src=x onerror="window.__xss=1">';
  let dialogShown = false;
  page.on('dialog', async (dialog) => {
    dialogShown = true;
    await dialog.dismiss();
  });
  await page.route('**/v1/auth/flow**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: {
          request_id: '019b0000-0000-7000-8000-000000000998',
          app: {
            app_id: '019b0000-0000-7000-8000-000000001001',
            slug: 'demo',
            name: 'Demo App',
            branding: { display_name: maliciousBrand, primary_color: '#123456' },
          },
          scopes: ['openid', 'profile'],
          logged_in: false,
          expires_at: '2026-12-31T00:00:00Z',
        },
      }),
    });
  });

  await page.goto(`${authBase}/auth/login?request_id=019b0000-0000-7000-8000-000000000998`);
  await expect(page.getByText(`登录到 ${maliciousBrand}`)).toBeVisible();
  expect(await page.locator('img[src="x"]').count()).toBe(0);
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(dialogShown).toBe(false);
});


