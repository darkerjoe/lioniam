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
const Tenants = lazy(() =>
  import('./pages/Tenants').then((module) => ({ default: module.Tenants })),
);
const Audit = lazy(() =>
  import('./pages/Audit').then((module) => ({ default: module.Audit })),
);
const PlatformAdmins = lazy(() =>
  import('./pages/PlatformAdmins').then((module) => ({ default: module.PlatformAdmins })),
);
const Applications = lazy(() =>
  import('./pages/Applications').then((module) => ({ default: module.Applications })),
);
const Roles = lazy(() =>
  import('./pages/Roles').then((module) => ({ default: module.Roles })),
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
        { path: 'tenants', element: withSuspense(<Tenants />) },
        { path: 'applications', element: withSuspense(<Applications />) },
        { path: 'roles', element: withSuspense(<Roles />) },
        { path: 'platform-admins', element: withSuspense(<PlatformAdmins />) },
        { path: 'audit', element: withSuspense(<Audit />) },
        { path: '*', element: withSuspense(<NotFound />) },
      ],
    },
  ],
  { basename: '/admin' },
);
