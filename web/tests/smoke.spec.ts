import { expect, test } from '@playwright/test';

const authBase = 'http://127.0.0.1:5182';
const adminBase = 'http://127.0.0.1:5180';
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
  await page.route('**/v1/auth/login', async (route) => {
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

test('认证前端注册申请表单可用', async ({ page }) => {
  await mockSession(page);
  let registerBody: Record<string, unknown> = {};
  await page.route('**/v1/auth/register', async (route) => {
    registerBody = route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        code: 0,
        message: 'ok',
        data: { request_id: 'reg-1', status: 'pending_email_verification' },
      }),
    });
  });

  await page.goto(`${authBase}/auth/register`);
  await page.getByPlaceholder('name@example.com').fill('bob@example.com');
  await page.getByPlaceholder('你的显示名称').fill('Bob');
  await page.getByRole('button', { name: '提交申请' }).click();

  await expect(page.getByText('请查收验证邮件')).toBeVisible();
  expect(registerBody.email).toBe('bob@example.com');
  expect(registerBody.display_name).toBe('Bob');
});

test('管理后台骨架可打开总览页', async ({ page }) => {
  await page.goto(`${adminBase}/admin/dashboard`);
  await expect(page).toHaveTitle('LionIAM 管理后台');
  await expect(page.getByText('当前阶段')).toBeVisible();
});
