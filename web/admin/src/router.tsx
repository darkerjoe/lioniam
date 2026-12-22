import { lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { Spin } from 'antd';
import { createBrowserRouter, Navigate } from 'react-router-dom';
import { RequireAuth } from './auth/RequireAuth';
import { AppShell } from './shell/AppShell';

const Dashboard = lazy(() =>
  import('./pages/Dashboard').then((module) => ({ default: module.Dashboard })),
);
const Users = lazy(() =>
  import('./pages/Users').then((module) => ({ default: module.Users })),
);
const RegistrationRequests = lazy(() =>
  import('./pages/RegistrationRequests').then((module) => ({ default: module.RegistrationRequests })),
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
        { path: 'users', element: withSuspense(<Users />) },
        { path: 'registration-requests', element: withSuspense(<RegistrationRequests />) },
        { path: 'tenants', element: placeholder('租户', '租户、成员与邀请') },
        { path: 'applications', element: placeholder('应用', '应用、凭据、接入申请与权限目录') },
        { path: 'roles', element: placeholder('角色与授权', '角色、绑定与资源 ACL') },
        { path: 'platform-admins', element: placeholder('平台管理员', '平台管理员授予与撤销') },
        { path: 'audit', element: placeholder('审计', '认证、管理与敏感授权事件') },
        { path: '*', element: withSuspense(<NotFound />) },
      ],
    },
  ],
  { basename: '/admin' },
);
