import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { Link } from 'react-router-dom';
import { forgotPassword, friendlyError } from '../api/auth';

type ForgotValues = { email: string };

export function ForgotPassword() {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [accepted, setAccepted] = useState(false);

  async function handleFinish(values: ForgotValues) {
    setError('');
    setSubmitting(true);
    try {
      await forgotPassword(values.email);
      setAccepted(true);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (accepted) {
    return (
      <Card className="auth-card" title="重置密码" bordered={false}>
        <Result
          status="success"
          title="请查收邮件"
          subTitle="如果该邮箱对应一个可用账号，我们会发送密码重置链接。"
          extra={
            <Link to="/login">
              <Button type="primary">返回登录</Button>
            </Link>
          }
        />
      </Card>
    );
  }

  return (
    <Card className="auth-card" title="忘记密码" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<ForgotValues> layout="vertical" onFinish={(values) => void handleFinish(values)}>
        <Form.Item
          label="邮箱"
          name="email"
          rules={[
            { required: true, message: '请输入邮箱' },
            { type: 'email', message: '邮箱格式不正确' },
          ]}
        >
          <Input placeholder="name@example.com" autoComplete="email" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          发送重置邮件
        </Button>
      </Form>
    </Card>
  );
}
