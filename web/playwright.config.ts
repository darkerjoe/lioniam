import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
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
    },
    {
      command: 'pnpm --filter @lioniam/admin dev',
      url: 'http://127.0.0.1:5180/admin/dashboard',
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
});
