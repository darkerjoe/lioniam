import { lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { Spin } from 'antd';
import { createBrowserRouter, Navigate } from 'react-router-dom';
import { RequireAuth } from './auth/RequireAuth';
import { AppShell } from './shell/AppShell';

const Dashboard = lazy(() =>
  import('./pages/Dashboard').then((module) => ({ default: module.Dashboard })),
);
const Placeholder = lazy(() =>
  import('./pages/Placeholder').then((module) => ({ default: module.Placeholder })),
);
const OAuthCallback = lazy(() =>
  import('./pages/OAuthCallback').then((module) => ({ default: module.OAuthCallback })),
);
const NotFound = lazy(() =>
  import('./pages/NotFound').then((module) => ({ default: module.NotFound })),
);

function withSuspense(element: ReactNode) {
  return (
    <Suspense fallback={<Spin style={{ display: 'block', marginTop: 48 }} />}>
      {element}
    </Suspense>
  );
}

function placeholder(title: string, subtitle: string) {
  return withSuspense(<Placeholder title={title} subtitle={subtitle} />);
}

export const router = createBrowserRouter(
  [
    {
      path: '/oauth/callback',
      element: withSuspense(<OAuthCallback />),
    },
    {
      path: '/',
      element: (
        <RequireAuth>
          <AppShell />
        </RequireAuth>
      ),
      children: [
        { index: true, element: <Navigate to="/dashboard" replace /> },
        { path: 'dashboard', element: withSuspense(<Dashboard />) },
        { path: 'users', element: placeholder('用户', '用户查询、状态与生命周期管理') },
        {
          path: 'registration-requests',
          element: placeholder('注册审核', '注册申请审核、激活与拒绝'),
        },
        { path: 'tenants', element: placeholder('租户', '租户、成员与邀请') },
        { path: 'applications', element: placeholder('应用', '应用、凭据、接入申请与权限目录') },
        { path: 'roles', element: placeholder('角色与授权', '角色、绑定与资源 ACL') },
        { path: 'audit', element: placeholder('审计', '认证、管理与敏感授权事件') },
        { path: '*', element: withSuspense(<NotFound />) },
      ],
    },
  ],
  { basename: '/admin' },
);
