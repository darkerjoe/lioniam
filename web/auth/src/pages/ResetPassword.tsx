import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { Link, useSearchParams } from 'react-router-dom';
import { friendlyError, resetPassword } from '../api/auth';

type ResetValues = {
  token: string;
  password: string;
  confirmPassword: string;
};

export function ResetPassword() {
  const [searchParams] = useSearchParams();
  const initialToken = searchParams.get('token') ?? '';
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  async function handleFinish(values: ResetValues) {
    setError('');
    setSubmitting(true);
    try {
      await resetPassword(values.token, values.password);
      setDone(true);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (done) {
    return (
      <Card className="auth-card" title="密码已重置" bordered={false}>
        <Result
          status="success"
          title="密码重置成功"
          subTitle="请使用新密码登录。"
          extra={
            <Link to="/login">
              <Button type="primary">前往登录</Button>
            </Link>
          }
        />
      </Card>
    );
  }

  return (
    <Card className="auth-card" title="重置密码" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      <Alert
        type="info"
        className="auth-notice"
        message="请设置新密码；密码至少 12 个字符。"
      />
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<ResetValues>
        layout="vertical"
        initialValues={{ token: initialToken }}
        onFinish={(values) => void handleFinish(values)}
      >
        <Form.Item name="token" hidden={Boolean(initialToken)} rules={[{ required: true, message: '请输入重置令牌' }]}>
          <Input placeholder="粘贴重置令牌" />
        </Form.Item>
        <Form.Item
          label="新密码"
          name="password"
          rules={[
            { required: true, message: '请输入新密码' },
            { min: 12, message: '密码至少 12 个字符' },
            { max: 128, message: '密码最多 128 个字符' },
          ]}
        >
          <Input.Password placeholder="至少 12 个字符" autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          label="确认新密码"
          name="confirmPassword"
          dependencies={['password']}
          rules={[
            { required: true, message: '请再次输入新密码' },
            ({ getFieldValue }) => ({
              validator(_, value) {
                if (!value || getFieldValue('password') === value) {
                  return Promise.resolve();
                }
                return Promise.reject(new Error('两次输入的密码不一致'));
              },
            }),
          ]}
        >
          <Input.Password placeholder="再次输入新密码" autoComplete="new-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          重置密码
        </Button>
      </Form>
    </Card>
  );
}
