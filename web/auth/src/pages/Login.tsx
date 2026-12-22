import { Alert, Button, Card, Form, Input, Typography } from 'antd';
import { LockOutlined, UserOutlined } from '@ant-design/icons';

export function Login() {
  return (
    <Card className="auth-card" title="登录" bordered={false}>
      <Alert
        type="info"
        message="当前为 M1 工程骨架"
        description="登录、CSRF 与授权码流程将在 M2/M3 接入；此处仅保留页面形态。"
        className="auth-notice"
      />
      <Form layout="vertical" disabled aria-label="登录表单（M1 骨架，尚未启用）">
        <Form.Item label="账号" name="identifier">
          <Input prefix={<UserOutlined />} placeholder="邮箱或用户名" autoComplete="username" />
        </Form.Item>
        <Form.Item label="密码" name="password">
          <Input.Password prefix={<LockOutlined />} placeholder="密码" autoComplete="current-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block disabled>
          登录
        </Button>
      </Form>
      <Typography.Paragraph type="secondary" className="auth-hint">
        登录服务由 LionIAM 提供；应用不会接收你的密码。
      </Typography.Paragraph>
    </Card>
  );
}
