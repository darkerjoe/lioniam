import { lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { Spin } from 'antd';
import { createBrowserRouter, Navigate } from 'react-router-dom';
import { AuthLayout } from './components/AuthLayout';

const Login = lazy(() => import('./pages/Login').then((module) => ({ default: module.Login })));
const Placeholder = lazy(() =>
  import('./pages/Placeholder').then((module) => ({ default: module.Placeholder })),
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

function placeholder(title: string, description: string) {
  return withSuspense(<Placeholder title={title} description={description} />);
}

export const router = createBrowserRouter(
  [
    {
      path: '/',
      element: <AuthLayout />,
      children: [
        { index: true, element: <Navigate to="/login" replace /> },
        { path: 'login', element: withSuspense(<Login />) },
        { path: 'register', element: placeholder('注册申请', '提交注册申请并经邮箱验证/审核后激活') },
        { path: 'verify-email', element: placeholder('邮箱验证', '通过一次性令牌验证邮箱') },
        { path: 'activate', element: placeholder('激活账号', '审核通过后设置密码并激活') },
        { path: 'forgot-password', element: placeholder('忘记密码', '请求密码重置邮件') },
        { path: 'reset-password', element: placeholder('重置密码', '通过一次性令牌设置新密码') },
        { path: 'logout', element: placeholder('退出登录', '销毁当前 IAM 会话') },
        { path: '*', element: withSuspense(<NotFound />) },
      ],
    },
  ],
  { basename: '/auth' },
);
