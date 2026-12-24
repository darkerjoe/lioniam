import { Alert, Button, Select, Spin, type BreadcrumbProps, type MenuProps } from 'antd';
import {
  AppstoreOutlined,
  AuditOutlined,
  BankOutlined,
  DashboardOutlined,
  LogoutOutlined,
  SafetyCertificateOutlined,
  SolutionOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { LionAppearanceButton, LionHeaderUser, LionLayout, LionUserPanel } from '@dmt/lionui-react';
import { AdminProvider, useAdmin } from '../auth/AdminContext';
import { getCurrentUser, logoutAdmin } from '../auth/oauth';

const pageNames: Record<string, string> = {
  '/dashboard': '总览',
  '/users': '用户',
  '/registration-requests': '注册审核',
  '/tenants': '租户',
  '/applications': '应用',
  '/roles': '角色与授权',
  '/platform-admins': '平台管理员',
  '/audit': '审计',
  '/oauth/callback': 'OAuth 回调',
};

function findSelectedMenuKey(
  items: MenuProps['items'],
  pathname: string,
): string | undefined {
  for (const item of items ?? []) {
    if (!item) {
      continue;
    }
    const children = 'children' in item ? item.children : undefined;
    if (Array.isArray(children)) {
      const childKey = findSelectedMenuKey(children, pathname);
      if (childKey) {
        return childKey;
      }
      continue;
    }
    if ('key' in item && item.key !== undefined) {
      const key = String(item.key);
      if (pathname === key || pathname.startsWith(`${key}/`)) {
        return key;
      }
    }
  }
  return undefined;
}

export function AppShell() {
  return (
    <AdminProvider>
      <AppShellLayout />
    </AdminProvider>
  );
}

function AppShellLayout() {
  const currentUser = getCurrentUser();
  const { me, loading, error, refresh, selectedTenantId, setSelectedTenantId, hasPermission } = useAdmin();
  const location = useLocation();
  const navigate = useNavigate();
  const pageName = pageNames[location.pathname] ?? '页面';
  const displayName =
    currentUser?.name || me?.display_name || currentUser?.email || '管理员';

  const identityItems: MenuProps['items'] = [
    ...(me?.platform_admin
      ? [{ key: '/users', icon: <TeamOutlined />, label: '用户' }]
      : []),
    ...(me?.platform_admin || hasPermission('iam.registration.review')
      ? [{ key: '/registration-requests', icon: <SolutionOutlined />, label: '注册审核' }]
      : []),
    { key: '/tenants', icon: <BankOutlined />, label: '租户' },
    ...(me?.platform_admin
      ? [{ key: '/platform-admins', icon: <UserOutlined />, label: '平台管理员' }]
      : []),
  ];
  const authorizationItems: MenuProps['items'] = [
    ...(me?.platform_admin
      ? [{ key: '/applications', icon: <AppstoreOutlined />, label: '应用' }]
      : []),
    ...(me?.platform_admin || hasPermission('iam.role.manage') || hasPermission('iam.grant.manage')
      ? [{ key: '/roles', icon: <SafetyCertificateOutlined />, label: '角色与授权' }]
      : []),
  ];
  const auditItems: MenuProps['items'] = [
    ...(me?.platform_admin || hasPermission('iam.audit.read')
      ? [{ key: '/audit', icon: <AuditOutlined />, label: '审计' }]
      : []),
  ];
  const menuItems: MenuProps['items'] = [
    { key: '/dashboard', icon: <DashboardOutlined />, label: '总览' },
    ...(identityItems?.length
      ? [{ key: 'identity', icon: <TeamOutlined />, label: '身份与租户', children: identityItems }]
      : []),
    ...(authorizationItems?.length
      ? [{ key: 'authorization', icon: <AppstoreOutlined />, label: '应用与授权', children: authorizationItems }]
      : []),
    ...(auditItems?.length
      ? [{ key: 'audit-group', icon: <AuditOutlined />, label: '安全与审计', children: auditItems }]
      : []),
  ];
  const selectedKey = findSelectedMenuKey(menuItems, location.pathname);
  const parentKeyByRoute: Record<string, string> = {
    '/users': 'identity',
    '/registration-requests': 'identity',
    '/tenants': 'identity',
    '/platform-admins': 'identity',
    '/applications': 'authorization',
    '/roles': 'authorization',
    '/audit': 'audit-group',
  };
  const defaultOpenKeys =
    selectedKey && parentKeyByRoute[selectedKey] ? [parentKeyByRoute[selectedKey]] : [];

  const breadcrumbItems: BreadcrumbProps['items'] = [
    { title: <Link to="/dashboard">总览</Link> },
    { title: pageName },
  ];

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', paddingTop: 160 }}>
        <Spin size="large" tip="正在加载管理员上下文..." />
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ maxWidth: 560, margin: '96px auto', padding: '0 24px' }}>
        <Alert
          type="error"
          showIcon
          message="无法加载管理员上下文"
          description={error}
          action={<Button onClick={() => void refresh()}>重试</Button>}
        />
      </div>
    );
  }

  return (
    <LionLayout
      title="LionIAM"
      logo={<span className="starter-logo">LI</span>}
      sidebarHeader={
        <LionUserPanel
          name={displayName}
          description={
            currentUser?.email ||
            (me?.platform_admin ? '平台管理员' : me?.display_name || '管理员')
          }
        />
      }
      searchable
      menu={menuItems}
      selectedKeys={selectedKey ? [selectedKey] : []}
      defaultOpenKeys={defaultOpenKeys}
      onMenuSelect={(key) => navigate(key)}
      breadcrumb={breadcrumbItems}
      headerActions={
        <>
          {me && me.tenants.length > 0 ? (
            <Select
              size="small"
              style={{ minWidth: 170 }}
              value={selectedTenantId || undefined}
              placeholder="选择租户"
              options={me.tenants.map((tenant) => ({
                value: tenant.tenant_id,
                label: tenant.name,
              }))}
              onChange={setSelectedTenantId}
              aria-label="当前租户"
            />
          ) : null}
          <LionHeaderUser
            name={displayName}
            actions={[{ key: 'logout', icon: <LogoutOutlined />, label: '退出登录' }]}
            onAction={(key) => {
              if (key === 'logout') {
                void logoutAdmin();
              }
            }}
          />
          <LionAppearanceButton />
        </>
      }
      footer="LionIAM · 统一身份与访问管理"
    >
      <Outlet />
    </LionLayout>
  );
}
