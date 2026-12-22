import { useState } from 'react';
import { Alert, Button, Card, Result } from 'antd';
import { Link } from 'react-router-dom';
import { friendlyError, logout } from '../api/auth';

export function Logout() {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  async function handleLogout() {
    setError('');
    setSubmitting(true);
    try {
      await logout();
      setDone(true);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (done) {
    return (
      <Card className="auth-card" title="已退出登录" bordered={false}>
        <Result
          status="success"
          title="会话已结束"
          subTitle="你已从 LionIAM 退出。"
          extra={
            <Link to="/login">
              <Button type="primary">重新登录</Button>
            </Link>
          }
        />
      </Card>
    );
  }

  return (
    <Card className="auth-card" title="退出登录" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      <Alert
        type="info"
        className="auth-notice"
        message="退出后将销毁当前 LionIAM 会话。"
      />
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Button type="primary" danger block loading={submitting} onClick={() => void handleLogout()}>
        确认退出
      </Button>
    </Card>
  );
}
