import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { Link, useSearchParams } from 'react-router-dom';
import { activate, friendlyError } from '../api/auth';

type ActivateValues = {
  token: string;
  password: string;
  confirmPassword: string;
};

export function Activate() {
  const [searchParams] = useSearchParams();
  const initialToken = searchParams.get('token') ?? '';
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  async function handleFinish(values: ActivateValues) {
    setError('');
    setSubmitting(true);
    try {
      await activate(values.token, values.password);
      setDone(true);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (done) {
    return (
      <Card className="auth-card" title="账号已激活" bordered={false}>
        <Result
          status="success"
          title="账号激活成功"
          subTitle="现在可以使用邮箱和密码登录 LionIAM。"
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
    <Card className="auth-card" title="激活账号" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      <Alert
        type="info"
        className="auth-notice"
        message="请设置密码完成激活；密码至少 12 个字符。"
      />
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<ActivateValues>
        layout="vertical"
        initialValues={{ token: initialToken }}
        onFinish={(values) => void handleFinish(values)}
      >
        <Form.Item
          name="token"
          hidden={Boolean(initialToken)}
          rules={[{ required: true, message: '请输入激活令牌' }]}
        >
          <Input placeholder="粘贴激活令牌" />
        </Form.Item>
        <Form.Item
          label="设置密码"
          name="password"
          rules={[
            { required: true, message: '请输入密码' },
            { min: 12, message: '密码至少 12 个字符' },
            { max: 128, message: '密码最多 128 个字符' },
          ]}
        >
          <Input.Password placeholder="至少 12 个字符" autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          label="确认密码"
          name="confirmPassword"
          dependencies={['password']}
          rules={[
            { required: true, message: '请再次输入密码' },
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
          <Input.Password placeholder="再次输入密码" autoComplete="new-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          激活账号
        </Button>
      </Form>
    </Card>
  );
}
