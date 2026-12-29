import { useEffect, useState } from 'react';
import { Alert, Button, Card, Input, List, Popconfirm, Result, Spin, Tag } from 'antd';
import { MailOutlined, MobileOutlined, WechatOutlined } from '@ant-design/icons';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  type Authenticator,
  type AuthSessionData,
  completeEmailBinding,
  completeSMSBinding,
  friendlyError,
  getSession,
  listAuthenticators,
  logout,
  removeAuthenticator,
  startEmailBinding,
  startSMSBinding,
  startWeChatBinding,
} from '../api/auth';

const METHOD_LABELS: Record<string, string> = {
  password: '密码',
  sms: '短信',
  wechat: '微信',
  email: '邮箱',
};

export function Account() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [session, setSession] = useState<AuthSessionData | null>(null);
  const [items, setItems] = useState<Authenticator[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [phone, setPhone] = useState('');
  const [smsCode, setSMSCode] = useState('');
  const [challengeID, setChallengeID] = useState('');
  const [sending, setSending] = useState(false);
  const [binding, setBinding] = useState(false);
  const [removingID, setRemovingID] = useState('');
  const [email, setEmail] = useState('');
  const [emailCode, setEmailCode] = useState('');
  const [emailChallengeID, setEmailChallengeID] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailBinding, setEmailBinding] = useState(false);
  const [wechatBinding, setWechatBinding] = useState(false);

  async function loadAccount() {
    const [next, nextSession] = await Promise.all([listAuthenticators(), getSession()]);
    setItems(next);
    setSession(nextSession);
  }

  useEffect(() => {
    let active = true;
    getSession()
      .then(async (data) => {
        if (!active) {
          return;
        }
        setSession(data);
        if (data.authenticated) {
          const next = await listAuthenticators();
          if (active) {
            setItems(next);
          }
        }
      })
      .catch((cause) => {
        if (active) {
          setError(friendlyError(cause));
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (searchParams.get('bind') !== 'wechat') {
      return;
    }
    if (searchParams.get('status') === 'success') {
      setNotice('微信已绑定');
    } else {
      setError('微信绑定失败，请重试。');
    }
  }, [searchParams]);

  async function handleSendCode() {
    if (!phone.trim()) {
      setError('请输入手机号');
      return;
    }
    setError('');
    setNotice('');
    setSending(true);
    try {
      const result = await startSMSBinding(phone.trim());
      setChallengeID(result.challenge_id);
      setSMSCode('');
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setSending(false);
    }
  }

  async function handleCompleteBinding() {
    if (!challengeID || !smsCode.trim()) {
      setError('请输入验证码');
      return;
    }
    setError('');
    setNotice('');
    setBinding(true);
    try {
      await completeSMSBinding(challengeID, smsCode.trim());
      setChallengeID('');
      setSMSCode('');
      setPhone('');
      setNotice('手机号已绑定');
      await loadAccount();
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setBinding(false);
    }
  }

  async function handleSendEmailCode() {
    if (!email.trim()) {
      setError('请输入邮箱');
      return;
    }
    setError('');
    setNotice('');
    setEmailSending(true);
    try {
      const result = await startEmailBinding(email.trim());
      setEmailChallengeID(result.challenge_id);
      setEmailCode('');
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setEmailSending(false);
    }
  }

  async function handleCompleteEmailBinding() {
    if (!emailChallengeID || !emailCode.trim()) {
      setError('请输入邮箱验证码');
      return;
    }
    setError('');
    setNotice('');
    setEmailBinding(true);
    try {
      await completeEmailBinding(emailChallengeID, emailCode.trim());
      setEmailChallengeID('');
      setEmailCode('');
      setEmail('');
      setNotice('邮箱已绑定');
      await loadAccount();
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setEmailBinding(false);
    }
  }

  async function handleStartWeChatBinding() {
    setError('');
    setNotice('');
    setWechatBinding(true);
    try {
      const result = await startWeChatBinding();
      window.location.assign(result.authorization_url);
    } catch (cause) {
      setError(friendlyError(cause));
      setWechatBinding(false);
    }
  }

  async function handleRemove(authenticatorID: string) {
    setError('');
    setNotice('');
    setRemovingID(authenticatorID);
    try {
      await removeAuthenticator(authenticatorID);
      setNotice('认证器已移除');
      await loadAccount();
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setRemovingID('');
    }
  }

  async function handleLogout() {
    try {
      await logout();
      navigate('/login', { replace: true });
    } catch (cause) {
      setError(friendlyError(cause));
    }
  }

  if (loading) {
    return (
      <Card className="auth-card" bordered={false}>
        <Spin style={{ display: 'block', margin: '24px auto' }} />
      </Card>
    );
  }

  if (!session?.authenticated) {
    return (
      <Card className="auth-card" bordered={false}>
        <Result
          status="info"
          title="请先登录"
          subTitle="登录后才能管理密码、短信、微信和邮箱等登录方式。"
          extra={
            <Link to="/login">
              <Button type="primary">返回登录</Button>
            </Link>
          }
        />
      </Card>
    );
  }

  const hasWeChat = items.some((item) => item.method === 'wechat');
  const boundEmail = session.user?.email ?? '';

  return (
    <Card
      className="auth-card"
      title="账号安全"
      bordered={false}
      extra={<Link to="/login">返回登录</Link>}
    >
      {error ? <Alert type="error" message={error} className="auth-notice" /> : null}
      {notice ? <Alert type="success" message={notice} className="auth-notice" /> : null}
      <List
        className="auth-account-list"
        dataSource={items}
        locale={{ emptyText: '尚未配置认证器' }}
        renderItem={(item) => (
          <List.Item
            actions={[
              <Popconfirm
                key={item.id}
                title="移除这个认证器？"
                description="移除后不能再使用该方式登录。"
                onConfirm={() => void handleRemove(item.id)}
                okText="移除"
                cancelText="取消"
                disabled={items.length <= 1}
              >
                <Button
                  danger
                  size="small"
                  disabled={items.length <= 1}
                  loading={removingID === item.id}
                >
                  移除
                </Button>
              </Popconfirm>,
            ]}
          >
            <List.Item.Meta
              title={
                <span>
                  {METHOD_LABELS[item.method] ?? item.method}
                  <Tag className="auth-account-tag">已启用</Tag>
                </span>
              }
              description={item.identifier}
            />
          </List.Item>
        )}
      />
      <div className="auth-account-hint">
        {items.length <= 1 ? '至少保留一个认证器，当前认证器不可移除。' : '可以移除不再使用的认证器。'}
      </div>

      <div className="auth-account-bind">
        <div className="auth-account-bind__title">绑定手机号</div>
        <div className="auth-sms-row">
          <Input
            prefix={<MobileOutlined />}
            placeholder="手机号"
            value={phone}
            onChange={(event) => setPhone(event.target.value)}
            autoComplete="tel"
            aria-label="绑定手机号"
          />
          <Button onClick={() => void handleSendCode()} loading={sending} disabled={!phone.trim()}>
            获取验证码
          </Button>
        </div>
        {challengeID ? (
          <>
            <Input
              placeholder="短信验证码"
              value={smsCode}
              onChange={(event) => setSMSCode(event.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              aria-label="绑定验证码"
            />
            <Button
              type="primary"
              block
              onClick={() => void handleCompleteBinding()}
              loading={binding}
              disabled={!smsCode.trim()}
            >
              绑定手机号
            </Button>
          </>
        ) : null}
      </div>

      <div className="auth-account-bind">
        <div className="auth-account-bind__title">绑定微信</div>
        {hasWeChat ? (
          <div className="auth-account-hint">已绑定微信登录。</div>
        ) : (
          <Button
            icon={<WechatOutlined />}
            onClick={() => void handleStartWeChatBinding()}
            loading={wechatBinding}
            block
          >
            使用微信授权绑定
          </Button>
        )}
      </div>

      <div className="auth-account-bind">
        <div className="auth-account-bind__title">绑定邮箱</div>
        {boundEmail ? (
          <div className="auth-account-hint">当前邮箱：{boundEmail}</div>
        ) : (
          <>
            <div className="auth-sms-row">
              <Input
                prefix={<MailOutlined />}
                placeholder="邮箱"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                autoComplete="email"
                aria-label="绑定邮箱"
              />
              <Button onClick={() => void handleSendEmailCode()} loading={emailSending} disabled={!email.trim()}>
                获取验证码
              </Button>
            </div>
            {emailChallengeID ? (
              <>
                <Input
                  placeholder="邮箱验证码"
                  value={emailCode}
                  onChange={(event) => setEmailCode(event.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  aria-label="邮箱验证码"
                />
                <Button
                  type="primary"
                  block
                  onClick={() => void handleCompleteEmailBinding()}
                  loading={emailBinding}
                  disabled={!emailCode.trim()}
                >
                  绑定邮箱
                </Button>
              </>
            ) : null}
          </>
        )}
      </div>

      <div className="auth-links">
        <Button type="link" onClick={() => void handleLogout()}>
          退出登录
        </Button>
      </div>
    </Card>
  );
}
