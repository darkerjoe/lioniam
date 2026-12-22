import { Avatar, Button, type BreadcrumbProps, type MenuProps } from 'antd';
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
import { getCurrentUser, logoutAdmin } from '../auth/oauth';

const menuItems: MenuProps['items'] = [
  { key: '/dashboard', icon: <DashboardOutlined />, label: '总览' },
  { key: '/users', icon: <TeamOutlined />, label: '用户' },
  { key: '/registration-requests', icon: <SolutionOutlined />, label: '注册审核' },
  { key: '/tenants', icon: <BankOutlined />, label: '租户' },
  { key: '/applications', icon: <AppstoreOutlined />, label: '应用' },
  { key: '/roles', icon: <SafetyCertificateOutlined />, label: '角色与授权' },
  { key: '/audit', icon: <AuditOutlined />, label: '审计' },
];

const pageNames: Record<string, string> = {
  '/dashboard': '总览',
  '/users': '用户',
  '/registration-requests': '注册审核',
  '/tenants': '租户',
  '/applications': '应用',
  '/roles': '角色与授权',
  '/audit': '审计',
  '/oauth/callback': 'OAuth 回调',
};

export function AppShell() {
  const currentUser = getCurrentUser();
  const location = useLocation();
  const navigate = useNavigate();
  const pageName = pageNames[location.pathname] ?? '页面';
  const selectedKey = menuItems
    ?.map((item) => String(item?.key))
    .find((key) => location.pathname === key || location.pathname.startsWith(`${key}/`));

  const breadcrumbItems: BreadcrumbProps['items'] = [
    { title: <Link to="/dashboard">总览</Link> },
    { title: pageName },
  ];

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
          <Avatar size={24} icon={<UserOutlined />} />
          <span className="starter-user__name">{currentUser?.name || currentUser?.email || '管理员'}</span>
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
