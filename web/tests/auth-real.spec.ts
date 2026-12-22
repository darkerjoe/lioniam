import { execFileSync } from 'node:child_process';
import { expect, test } from '@playwright/test';

const authBase = 'http://127.0.0.1:5182';
const backendEnabled = process.env.LIONIAM_E2E_BACKEND === '1';
const adminBin = process.env.LIONIAM_E2E_ADMIN_BIN ?? '';
const dbReady = Boolean(process.env.LIONIAM_DB_DSN);

function runAdmin(args: string[]): string {
  return execFileSync(adminBin, args, {
    encoding: 'utf8',
    env: { ...process.env, LIONIAM_ENV: 'development' },
  });
}

test.describe('real backend auth', () => {
  test.skip(!backendEnabled, 'set LIONIAM_E2E_BACKEND=1 and provide LIONIAM_E2E_EMAIL/LIONIAM_E2E_PASSWORD to run');

  test('登录、会话 Cookie 与登出走真实 API', async ({ page }) => {
    const email = process.env.LIONIAM_E2E_EMAIL ?? 'e2e@example.com';
    const password = process.env.LIONIAM_E2E_PASSWORD ?? '';

    await page.goto(`${authBase}/auth/login`);
    await page.getByPlaceholder('邮箱或用户名').fill(email);
    await page.getByPlaceholder('密码').fill(password);
    await page.getByRole('button', { name: /登\s*录/ }).click();

    await expect(page.getByText('已登录', { exact: true })).toBeVisible();
    const cookies = await page.context().cookies(authBase);
    const sessionCookie = cookies.find((cookie) => cookie.name === 'lioniam_session');
    expect(sessionCookie).toBeTruthy();
    expect(sessionCookie?.httpOnly).toBe(true);

    await page.getByRole('button', { name: '退出登录' }).click();
    await expect(page.getByRole('button', { name: /登\s*录/ })).toBeVisible();
  });

  test('注册申请与忘记密码走真实 API', async ({ page }) => {
    const suffix = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const email = `e2e-register-${suffix}@example.com`;

    await page.goto(`${authBase}/auth/register`);
    await page.getByPlaceholder('name@example.com').fill(email);
    await page.getByPlaceholder('你的显示名称').fill('E2E Register');
    await page.getByRole('button', { name: '提交申请' }).click();
    await expect(page.getByText('请查收验证邮件')).toBeVisible();

    await page.goto(`${authBase}/auth/forgot-password`);
    await page.getByPlaceholder('name@example.com').fill(`e2e-forgot-${suffix}@example.com`);
    await page.getByRole('button', { name: '发送重置邮件' }).click();
    await expect(page.getByText('请查收邮件')).toBeVisible();
  });

  test('邀请链接激活账号', async ({ page }) => {
    test.skip(!adminBin || !dbReady, 'set LIONIAM_E2E_ADMIN_BIN and LIONIAM_DB_DSN to run');
    const suffix = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const tenant = runAdmin([
      'create-tenant',
      '-name',
      'E2E Tenant',
      '-slug',
      `e2e-${suffix}`,
    ]);
    const tenantID = tenant.match(/tenant ready: id=([0-9a-f-]+)/)?.[1];
    if (!tenantID) {
      throw new Error(`cannot parse tenant id: ${tenant}`);
    }
    const invitation = runAdmin([
      'invite',
      '-tenant-id',
      tenantID,
      '-email',
      `e2e-invite-${suffix}@example.com`,
      '-print-link',
    ]);
    const token = invitation.match(/token=([A-Za-z0-9_-]+)/)?.[1];
    if (!token) {
      throw new Error(`cannot parse invitation token: ${invitation}`);
    }

    await page.goto(`${authBase}/auth/activate?token=${encodeURIComponent(token)}`);
    await page.getByPlaceholder('至少 12 个字符').fill('invite password 123');
    await page.getByPlaceholder('再次输入密码').fill('invite password 123');
    await page.getByRole('button', { name: '激活账号' }).click();
    await expect(page.getByText('账号激活成功')).toBeVisible();
  });
});
