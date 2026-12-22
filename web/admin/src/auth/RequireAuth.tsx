import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Alert, Spin } from 'antd';
import { useLocation } from 'react-router-dom';
import { beginAdminLogin, getAccessToken, getAdminClientID } from './oauth';

export function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();
  const [error, setError] = useState('');
  const hasToken = Boolean(getAccessToken());

  useEffect(() => {
    if (hasToken) {
      return;
    }
    if (!getAdminClientID()) {
      setError('未配置 VITE_IAM_ADMIN_CLIENT_ID。请在仓库根目录运行 .\\setup-admin-client.bat（或 .\\dev-up.bat），然后重启管理后台开发服务器。');
      return;
    }
    const returnTo = `${location.pathname}${location.search}`;
    beginAdminLogin(returnTo).catch((cause: unknown) => {
      setError(cause instanceof Error ? cause.message : '无法发起 OAuth 登录');
    });
  }, [hasToken, location.pathname, location.search]);

  if (error) {
    return (
      <div style={{ maxWidth: 560, margin: '96px auto', padding: '0 24px' }}>
        <Alert type="error" showIcon message="管理后台登录失败" description={error} />
      </div>
    );
  }
  if (!hasToken) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', paddingTop: 160 }}>
        <Spin size="large" tip="正在跳转登录..." />
      </div>
    );
  }
  return <>{children}</>;
}
