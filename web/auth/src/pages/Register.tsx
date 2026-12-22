import { useState } from 'react';
import { Alert, Button, Card, Form, Input, Result } from 'antd';
import { Link } from 'react-router-dom';
import { friendlyError, register } from '../api/auth';

type RegisterValues = {
  email: string;
  display_name: string;
};

export function Register() {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [requestID, setRequestID] = useState('');

  async function handleFinish(values: RegisterValues) {
    setError('');
    setSubmitting(true);
    try {
      const result = await register(values);
      setRequestID(result.request_id);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  if (requestID) {
    return (
      <Card className="auth-card" title="申请已提交" bordered={false}>
        <Result
          status="success"
          title="请查收验证邮件"
          subTitle="完成邮箱验证后，管理员会审核你的注册申请。"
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
    <Card className="auth-card" title="注册申请" bordered={false} extra={<Link to="/login">返回登录</Link>}>
      <Alert
        type="info"
        className="auth-notice"
        message="提交申请后需要完成邮箱验证，并经管理员审核。"
      />
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      <Form<RegisterValues> layout="vertical" onFinish={(values) => void handleFinish(values)}>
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
        <Form.Item
          label="显示名称"
          name="display_name"
          rules={[{ required: true, message: '请输入显示名称' }, { max: 100, message: '最多 100 个字符' }]}
        >
          <Input placeholder="你的显示名称" autoComplete="name" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={submitting}>
          提交申请
        </Button>
      </Form>
    </Card>
  );
}
