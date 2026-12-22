import { Alert, Avatar, Button, Select, Spin, type BreadcrumbProps, type MenuProps } from 'antd';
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
import { LionLayout } from '@dmt/lionui-react';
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

  const menuItems: MenuProps['items'] = [
    { key: '/dashboard', icon: <DashboardOutlined />, label: '总览' },
    ...(me?.platform_admin ? [{ key: '/users', icon: <TeamOutlined />, label: '用户' }] : []),
    ...(me?.platform_admin || hasPermission('iam.registration.review')
      ? [{ key: '/registration-requests', icon: <SolutionOutlined />, label: '注册审核' }]
      : []),
    { key: '/tenants', icon: <BankOutlined />, label: '租户' },
    ...(me?.platform_admin ? [{ key: '/applications', icon: <AppstoreOutlined />, label: '应用' }] : []),
    ...(me?.platform_admin || hasPermission('iam.role.manage') || hasPermission('iam.grant.manage')
      ? [{ key: '/roles', icon: <SafetyCertificateOutlined />, label: '角色与授权' }]
      : []),
    ...(me?.platform_admin
      ? [{ key: '/platform-admins', icon: <UserOutlined />, label: '平台管理员' }]
      : []),
    ...(me?.platform_admin || hasPermission('iam.audit.read')
      ? [{ key: '/audit', icon: <AuditOutlined />, label: '审计' }]
      : []),
  ];
  const selectedKey = menuItems
    ?.map((item) => String(item?.key))
    .find((key) => location.pathname === key || location.pathname.startsWith(`${key}/`));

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
      menu={menuItems}
      selectedKeys={selectedKey ? [selectedKey] : []}
      onMenuSelect={(key) => navigate(key)}
      breadcrumb={breadcrumbItems}
      headerActions={
        <span className="starter-user">
          {me && me.tenants.length > 0 ? (
            <Select
              size="small"
              style={{ minWidth: 170 }}
              value={selectedTenantId || undefined}
              placeholder="选择租户"
              options={me.tenants.map((tenant) => ({ value: tenant.tenant_id, label: tenant.name }))}
              onChange={setSelectedTenantId}
              aria-label="当前租户"
            />
          ) : null}
          <Avatar size={24} icon={<UserOutlined />} />
          <span className="starter-user__name">
            {currentUser?.name || me?.display_name || currentUser?.email || '管理员'}
          </span>
          <Button
            type="text"
            size="small"
            icon={<LogoutOutlined />}
            aria-label="退出登录"
            onClick={() => void logoutAdmin()}
          />
        </span>
      }
      footer="LionIAM · 统一身份与访问管理"
    >
      <Outlet />
    </LionLayout>
  );
}
