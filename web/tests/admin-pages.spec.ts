import { expect, test } from '@playwright/test';
import { assertAdminTokenNotPersisted, mockAdminOAuth } from './admin-test-helpers';

const adminBase = 'http://127.0.0.1:5180';

test('管理后台用户停用与角色、应用、租户页面主流程', async ({ page }) => {
  let disabled = false;
  await mockAdminOAuth(page);
  await page.route('**/v1/admin/**', async (route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();
    const pageEnvelope = (data: unknown[], total = data.length) => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ code: 0, message: 'ok', data, meta: { page: 1, size: 20, total, pages: 1 } }),
    });
    const envelope = (data: unknown) => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ code: 0, message: 'ok', data }),
    });

    if (url.pathname === '/v1/admin/me') {
      await envelope({
        user_id: 'admin-1',
        display_name: 'E2E Admin',
        platform_admin: true,
        tenants: [{
          tenant_id: 'tenant-1',
          name: 'E2E Tenant',
          permissions: ['iam.role.manage', 'iam.grant.manage', 'iam.audit.read'],
        }],
      });
      return;
    }
    if (url.pathname === '/v1/admin/users' && method === 'GET') {
      await pageEnvelope([{
        id: 'user-1', email: 'user@example.com', email_verified: true, email_verified_at: null,
        display_name: 'E2E User', locale: null, timezone: null, status: 'active',
        last_login_at: null, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
        disabled_at: null, deleted_at: null,
      }], 1);
      return;
    }
    if (url.pathname === '/v1/admin/users/user-1/disable' && method === 'POST') {
      disabled = true;
      await envelope({
        id: 'user-1', email: 'user@example.com', email_verified: true, email_verified_at: null,
        display_name: 'E2E User', locale: null, timezone: null, status: 'disabled',
        last_login_at: null, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
        disabled_at: '2026-01-01T00:00:00Z', deleted_at: null,
      });
      return;
    }
    if (url.pathname === '/v1/admin/tenants' && method === 'GET') {
      await pageEnvelope([{
        id: 'tenant-1', name: 'E2E Tenant', slug: 'e2e-tenant', status: 'active', settings: {},
        created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', deleted_at: null,
      }], 1);
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1' && method === 'GET') {
      await envelope({
        id: 'tenant-1', name: 'E2E Tenant', slug: 'e2e-tenant', status: 'active', settings: {},
        created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', deleted_at: null,
      });
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1/roles' && method === 'GET') {
      await pageEnvelope([{
        id: 'role-1', tenant_id: 'tenant-1', code: 'owner', name: 'Owner', description: 'Owner role',
        is_system: true, permission_ids: ['perm-1'],
        created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
      }], 1);
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1/role-bindings' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1/grants' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/permissions' && method === 'GET') {
      await envelope([{
        id: 'perm-1', app_id: 'app-1', permission_key: 'doc.read', resource_type: 'doc',
        action: 'read', description: 'Read', created_at: '2026-01-01T00:00:00Z',
      }]);
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1/members' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/tenants/tenant-1/invitations' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/applications' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/application-requests' && method === 'GET') {
      await pageEnvelope([], 0);
      return;
    }
    if (url.pathname === '/v1/admin/auth-providers' && method === 'GET') {
      await envelope({
        items: [{
          id: 'provider-1', key: 'wechat-global', method: 'wechat', driver: 'wechat',
          channel: 'web_qr', application_id: '', identity_space: 'wechat-op',
          config: {}, secret_refs: { app_secret: 'LIONIAM_WECHAT_APP_SECRET' }, enabled: true,
          created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
        }],
      });
      return;
    }
    await envelope([]);
  });

  await page.goto(`${adminBase}/admin/users`);
  await expect(page.getByText('user@example.com')).toBeVisible({ timeout: 15_000 });
  await assertAdminTokenNotPersisted(page);
  await page.getByRole('button', { name: '禁用' }).click();
  await expect(page.getByText('禁用该用户？')).toBeVisible();
  await page.getByRole('button', { name: /确\s*定/ }).click();
  await expect.poll(() => disabled).toBe(true);

  const sidebar = page.getByRole('complementary', { name: '主导航' });
  const openMenuItem = async (group: string, item: string) => {
    const target = sidebar.getByText(item, { exact: true });
    if (!(await target.isVisible().catch(() => false))) {
      await sidebar.getByText(group, { exact: true }).click();
    }
    await target.click();
  };

  await openMenuItem('应用与授权', '角色与授权');
  await expect(page.getByText('Owner', { exact: true })).toBeVisible();
  await expect(page.getByText('系统角色', { exact: true })).toBeVisible();

  await openMenuItem('应用与授权', '应用');
  await expect(page.getByRole('button', { name: '创建应用' })).toBeVisible();

  await openMenuItem('应用与授权', '认证 Provider');
  await expect(page.getByText('wechat-global', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '新建 Provider' })).toBeVisible();

  await openMenuItem('身份与租户', '租户');
  await expect(page.getByText('E2E Tenant').first()).toBeVisible();
  await expect(page.getByRole('button', { name: '添加成员' })).toBeVisible();
});
