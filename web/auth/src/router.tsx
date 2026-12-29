import { lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { Spin } from 'antd';
import { createBrowserRouter, Navigate } from 'react-router-dom';
import { AuthLayout } from './components/AuthLayout';

const Login = lazy(() => import('./pages/Login').then((module) => ({ default: module.Login })));
const Register = lazy(() => import('./pages/Register').then((module) => ({ default: module.Register })));
const VerifyEmail = lazy(() =>
  import('./pages/VerifyEmail').then((module) => ({ default: module.VerifyEmail })),
);
const Activate = lazy(() => import('./pages/Activate').then((module) => ({ default: module.Activate })));
const Account = lazy(() => import('./pages/Account').then((module) => ({ default: module.Account })));
const ForgotPassword = lazy(() =>
  import('./pages/ForgotPassword').then((module) => ({ default: module.ForgotPassword })),
);
const ResetPassword = lazy(() =>
  import('./pages/ResetPassword').then((module) => ({ default: module.ResetPassword })),
);
const Logout = lazy(() => import('./pages/Logout').then((module) => ({ default: module.Logout })));
const NotFound = lazy(() => import('./pages/NotFound').then((module) => ({ default: module.NotFound })));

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
      path: '/',
      element: <AuthLayout />,
      children: [
        { index: true, element: <Navigate to="/login" replace /> },
        { path: 'login', element: withSuspense(<Login />) },
        { path: 'register', element: withSuspense(<Register />) },
        { path: 'verify-email', element: withSuspense(<VerifyEmail />) },
        { path: 'activate', element: withSuspense(<Activate />) },
        { path: 'account', element: withSuspense(<Account />) },
        { path: 'forgot-password', element: withSuspense(<ForgotPassword />) },
        { path: 'reset-password', element: withSuspense(<ResetPassword />) },
        { path: 'logout', element: withSuspense(<Logout />) },
        { path: '*', element: withSuspense(<NotFound />) },
      ],
    },
  ],
  { basename: '/auth' },
);
