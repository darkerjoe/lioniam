import { expect, test } from '@playwright/test';

const authBase = 'http://127.0.0.1:5182';

test.describe('real backend auth', () => {
  test.skip(
    process.env.LIONIAM_E2E_BACKEND !== '1',
    'set LIONIAM_E2E_BACKEND=1 and provide LIONIAM_E2E_EMAIL/LIONIAM_E2E_PASSWORD to run',
  );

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
});
