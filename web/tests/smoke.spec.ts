import { expect, test } from '@playwright/test';

test('认证前端骨架可打开登录页', async ({ page }) => {
  await page.goto('http://127.0.0.1:5182/auth/login');
  await expect(page).toHaveTitle('LionIAM 登录');
  await expect(page.getByText('当前为 M1 工程骨架')).toBeVisible();
});

test('管理后台骨架可打开总览页', async ({ page }) => {
  await page.goto('http://127.0.0.1:5180/admin/dashboard');
  await expect(page).toHaveTitle('LionIAM 管理后台');
  await expect(page.getByText('当前阶段')).toBeVisible();
});
