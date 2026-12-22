import { expect, test } from '@playwright/test';

const adminBase = 'http://127.0.0.1:5180';

test.describe('real backend admin auth', () => {
  test.skip(
    process.env.LIONIAM_ADMIN_E2E !== '1',
    'set LIONIAM_ADMIN_E2E=1, backend on 127.0.0.1:8080, and VITE_IAM_ADMIN_CLIENT_ID to run',
  );

  test('iam-admin 通过真实授权码 + PKCE 登录并登出', async ({ page }) => {
    const email = process.env.LIONIAM_ADMIN_E2E_EMAIL ?? 'admin@example.com';
    const password = process.env.LIONIAM_ADMIN_E2E_PASSWORD ?? '';

    await page.goto(`${adminBase}/admin/dashboard`);
    await page.waitForURL(/127\.0\.0\.1:5182\/auth\/login/, { timeout: 20_000 });
    await page.getByPlaceholder('邮箱或用户名').fill(email);
    await page.getByPlaceholder('密码').fill(password);
    await page.getByRole('button', { name: /登\s*录/ }).click();

    await expect(page).toHaveURL(`${adminBase}/admin/dashboard`, { timeout: 20_000 });
    await expect(page.getByText('管理总览')).toBeVisible();
    await expect(page.getByRole('banner').getByText('OAuth Admin')).toBeVisible();

    await page.getByRole('button', { name: '退出登录' }).click();
    await page.waitForURL(/127\.0\.0\.1:5182\/auth\/login/, { timeout: 20_000 });
  });
});
