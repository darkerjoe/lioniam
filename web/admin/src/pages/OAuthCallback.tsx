import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Card, Spin } from 'antd';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { beginAdminLogin, completeAdminLogin } from '../auth/oauth';

export function OAuthCallback() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const started = useRef(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (started.current) {
      return;
    }
    started.current = true;
    const authorizeError = searchParams.get('error');
    if (authorizeError) {
      setError(searchParams.get('error_description') || authorizeError);
      return;
    }
    const code = searchParams.get('code') ?? '';
    const state = searchParams.get('state') ?? '';
    if (!code) {
      setError('OAuth 回调缺少授权码。');
      return;
    }
    completeAdminLogin(code, state)
      .then((result) => navigate(result.returnTo, { replace: true }))
      .catch((cause: unknown) => {
        setError(cause instanceof Error ? cause.message : '登录失败');
      });
  }, [navigate, searchParams]);

  if (error) {
    return (
      <div style={{ maxWidth: 560, margin: '96px auto', padding: '0 24px' }}>
        <Card title="OAuth 登录失败" bordered={false}>
          <Alert type="error" showIcon message="无法完成管理后台登录" description={error} />
          <Button
            type="primary"
            style={{ marginTop: 16 }}
            onClick={() => {
              void beginAdminLogin('/dashboard').catch((cause: unknown) => {
                setError(cause instanceof Error ? cause.message : '无法重新登录');
              });
            }}
          >
            重新登录
          </Button>
        </Card>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', justifyContent: 'center', paddingTop: 160 }}>
      <Spin size="large" tip="正在完成 OAuth 登录..." />
    </div>
  );
}
