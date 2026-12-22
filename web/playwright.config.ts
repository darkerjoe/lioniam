import { defineConfig, devices } from '@playwright/test';

const inheritedEnv = Object.fromEntries(
  Object.entries(process.env).filter(([, value]) => value !== undefined),
) as Record<string, string>;

export default defineConfig({
  testDir: './tests',
  workers: 1,
  timeout: 30_000,
  use: {
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: [
    {
      command: 'pnpm --filter @lioniam/auth dev',
      url: 'http://127.0.0.1:5182/auth/login',
      reuseExistingServer: true,
      timeout: 120_000,
      env: inheritedEnv,
    },
    {
      command: 'pnpm --filter @lioniam/admin dev',
      url: 'http://127.0.0.1:5180/admin/dashboard',
      reuseExistingServer: true,
      timeout: 120_000,
      env: {
        ...inheritedEnv,
        VITE_IAM_ADMIN_CLIENT_ID: process.env.VITE_IAM_ADMIN_CLIENT_ID ?? 'test-admin-client',
      },
    },
  ],
});
