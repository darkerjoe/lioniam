import { useEffect, useState } from 'react';
import { Alert, Button, Card, Form, Input, Result, Segmented } from 'antd';
import { LockOutlined, MobileOutlined, UserOutlined, WechatOutlined } from '@ant-design/icons';
import { Link, useSearchParams } from 'react-router-dom';
import {
  type AuthFlowData,
  type AuthUser,
  friendlyError,
  getAuthMethods,
  getFlow,
  loginPassword,
  loginSMS,
  logout,
  startSMS,
  startWeChat,
} from '../api/auth';

type PasswordValues = {
  identifier: string;
  password: string;
};

const METHOD_LABELS: Record<string, string> = {
  password: '密码',
  sms: '短信验证码',
  wechat: '微信',
};

export function Login() {
  const [searchParams] = useSearchParams();
  const requestID = searchParams.get('request_id') ?? undefined;
  const [submitting, setSubmitting] = useState(false);
  const [methods, setMethods] = useState<string[]>(['password']);
  const [method, setMethod] = useState('password');
  const [error, setError] = useState('');
  const [user, setUser] = useState<AuthUser | null>(null);
  const [flow, setFlow] = useState<AuthFlowData | null>(null);
  const [smsPhone, setSMSPhone] = useState('');
  const [smsCode, setSMSCode] = useState('');
  const [smsChallenge, setSMSChallenge] = useState('');
  const [sendingSMS, setSendingSMS] = useState(false);
  const [wechatBusy, setWechatBusy] = useState(false);

  useEffect(() => {
    let active = true;
    getAuthMethods(requestID)
      .then((data) => {
        if (!active) {
          return;
        }
        const available = data.methods.filter((item) => methodLabel(item));
        const next = available.length === 0 ? ['password'] : available;
        setMethods(next);
        setMethod((current) => (next.includes(current) ? current : next[0]));
      })
      .catch(() => {
        if (active) {
          setMethods(['password']);
          setMethod('password');
        }
      });
    return () => {
      active = false;
    };
  }, [requestID]);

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

  function completeLogin(result: { user: AuthUser; redirect_to: string | null }) {
    if (result.redirect_to) {
      window.location.assign(result.redirect_to);
      return;
    }
    setUser(result.user);
  }

  async function handlePasswordFinish(values: PasswordValues) {
    setError('');
    setSubmitting(true);
    try {
      const result = await loginPassword({
        identifier: values.identifier,
        password: values.password,
        ...(requestID ? { request_id: requestID } : {}),
      });
      completeLogin(result);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSendSMS() {
    if (!smsPhone.trim()) {
      setError('请输入手机号');
      return;
    }
    setError('');
    setSendingSMS(true);
    try {
      const result = await startSMS({
        phone: smsPhone.trim(),
        ...(requestID ? { request_id: requestID } : {}),
      });
      setSMSChallenge(result.challenge_id);
      setSMSCode('');
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSendingSMS(false);
    }
  }

  async function handleSMSLogin() {
    if (!smsChallenge || !smsCode.trim()) {
      setError('请输入验证码');
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      const result = await loginSMS({ challenge_id: smsChallenge, code: smsCode.trim() });
      completeLogin(result);
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleWeChatLogin() {
    if (!requestID) {
      setError('请从应用登录入口发起微信登录');
      return;
    }
    setError('');
    setWechatBusy(true);
    try {
      const result = await startWeChat(requestID);
      window.location.assign(result.authorization_url);
    } catch (cause) {
      setWechatBusy(false);
      setError(friendlyError(cause));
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
        <div className="auth-links">
          <Link to="/account">管理登录方式</Link>
        </div>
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
      {methods.length > 1 ? (
        <Segmented
          className="auth-methods"
          block
          value={method}
          options={methods.map((item) => ({ value: item, label: METHOD_LABELS[item] }))}
          onChange={(value) => {
            setMethod(String(value));
            setError('');
          }}
        />
      ) : null}

      {method === 'password' ? (
        <Form<PasswordValues> layout="vertical" onFinish={(values) => void handlePasswordFinish(values)}>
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
      ) : null}

      {method === 'sms' ? (
        <div className="auth-method-panel">
          <div className="auth-sms-row">
            <Input
              prefix={<MobileOutlined />}
              placeholder="手机号"
              value={smsPhone}
              onChange={(event) => setSMSPhone(event.target.value)}
              autoComplete="tel"
              aria-label="手机号"
            />
            <Button onClick={() => void handleSendSMS()} loading={sendingSMS} disabled={!smsPhone.trim()}>
              获取验证码
            </Button>
          </div>
          {smsChallenge ? (
            <>
              <p className="auth-sms-hint">验证码已发送，请输入短信中的 6 位数字。</p>
              <Input
                placeholder="短信验证码"
                value={smsCode}
                onChange={(event) => setSMSCode(event.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                aria-label="短信验证码"
              />
              <Button
                type="primary"
                block
                className="auth-method-submit"
                onClick={() => void handleSMSLogin()}
                loading={submitting}
                disabled={!smsCode.trim()}
              >
                登录
              </Button>
            </>
          ) : null}
        </div>
      ) : null}

      {method === 'wechat' ? (
        <div className="auth-method-panel">
          <Button
            type="primary"
            block
            icon={<WechatOutlined />}
            loading={wechatBusy}
            onClick={() => void handleWeChatLogin()}
          >
            使用微信登录
          </Button>
          <p className="auth-hint">支持公众号、网页授权、小程序和移动应用等接入方式。</p>
        </div>
      ) : null}

      <div className="auth-links">
        <Link to="/forgot-password">忘记密码</Link>
      </div>
      <div className="auth-hint">登录服务由 LionIAM 提供；应用不会接收你的密码或验证码。</div>
    </Card>
  );
}

function methodLabel(method: string) {
  return METHOD_LABELS[method] ?? '';
}
