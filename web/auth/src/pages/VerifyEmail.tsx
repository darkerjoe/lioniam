import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { Link, useSearchParams } from 'react-router-dom';
import { friendlyError, verifyEmail } from '../api/auth';

type VerifyValues = { token: string };

export function VerifyEmail() {
  const [searchParams] = useSearchParams();
  const initialToken = searchParams.get('token') ?? '';
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [verified, setVerified] = useState(false);

  async function handleFinish(values: VerifyValues) {
    setError('');
    setSubmitting(true);
    try {
      await verifyEmail(values.token);
      setVerified(true);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (verified) {
    return (
      <Card className="auth-card" title="邮箱验证成功" bordered={false}>
        <Result
          status="success"
          title="邮箱已验证"
          subTitle="你的注册申请已进入审核；审核通过后会收到激活邮件。"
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
    <Card className="auth-card" title="验证邮箱" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<VerifyValues>
        layout="vertical"
        initialValues={{ token: initialToken }}
        onFinish={(values) => void handleFinish(values)}
      >
        <Form.Item
          name="token"
          label="验证令牌"
          hidden={Boolean(initialToken)}
          rules={[{ required: true, message: '请输入验证令牌' }]}
        >
          <Input placeholder="粘贴邮件中的验证令牌" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          验证邮箱
        </Button>
      </Form>
    </Card>
  );
}
