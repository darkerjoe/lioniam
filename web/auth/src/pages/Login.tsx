import { useEffect, useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { LockOutlined, UserOutlined } from '@ant-design/icons';
import { Link, useSearchParams } from 'react-router-dom';
import { type AuthFlowData, type AuthUser, friendlyError, getFlow, login, logout } from '../api/auth';

type LoginValues = {
  identifier: string;
  password: string;
};

export function Login() {
  const [searchParams] = useSearchParams();
  const requestID = searchParams.get('request_id') ?? undefined;
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [user, setUser] = useState<AuthUser | null>(null);
  const [flow, setFlow] = useState<AuthFlowData | null>(null);

  useEffect(() => {
    if (!requestID) {
      return undefined;
    }
    let active = true;
    getFlow(requestID)
      .then((data) => {
        if (active) {
          setFlow(data);
        }
      })
      .catch(() => {
        if (active) {
          setFlow(null);
        }
      });
    return () => {
      active = false;
    };
  }, [requestID]);

  const branding = flow?.app.branding;
  const brandName = branding?.display_name || flow?.app.name;
  const brandColor = branding?.primary_color && /^#[0-9A-Fa-f]{6}$/.test(branding.primary_color)
    ? branding.primary_color
    : undefined;
  const logoURL = branding?.logo_url && branding.logo_url.startsWith('https://') ? branding.logo_url : undefined;

  async function handleFinish(values: LoginValues) {
    setError('');
    setSubmitting(true);
    try {
      const result = await login({
        identifier: values.identifier,
        password: values.password,
        ...(requestID ? { request_id: requestID } : {}),
      });
      if (result.redirect_to) {
        window.location.assign(result.redirect_to);
        return;
      }
      setUser(result.user);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLogout() {
    setError('');
    try {
      await logout();
      setUser(null);
    } catch (cause) {
      setError(friendlyError(cause));
    }
  }

  if (user) {
    return (
      <Card className="auth-card" title="登录成功" bordered={false}>
        <Result
          status="success"
          title="已登录"
          subTitle={`${user.display_name}（${user.email}）`}
          extra={
            <Button type="primary" onClick={() => void handleLogout()}>
              退出登录
            </Button>
          }
        />
        {error ? <Alert type="error" message={error} /> : null}
      </Card>
    );
  }

  return (
    <Card className="auth-card" title="登录" bordered={false}>
      {brandName ? (
        <div className="auth-app-brand">
          {logoURL ? (
            <img className="auth-app-logo" src={logoURL} alt="" />
          ) : brandColor ? (
            <span className="auth-app-mark" style={{ backgroundColor: brandColor }} aria-hidden="true" />
          ) : null}
          <span>登录到 {brandName}</span>
        </div>
      ) : null}
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<LoginValues> layout="vertical" onFinish={(values) => void handleFinish(values)}>
        <Form.Item
          label="账号"
          name="identifier"
          rules={[{ required: true, message: '请输入邮箱或用户名' }]}
        >
          <Input prefix={<UserOutlined />} placeholder="邮箱或用户名" autoComplete="username" />
        </Form.Item>
        <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
          <Input.Password prefix={<LockOutlined />} placeholder="密码" autoComplete="current-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          登录
        </Button>
      </Form>
      <div className="auth-links">
        <Link to="/forgot-password">忘记密码</Link>
        <Link to="/register">注册申请</Link>
      </div>
      <div className="auth-hint">登录服务由 LionIAM 提供；应用不会接收你的密码。</div>
    </Card>
  );
}
