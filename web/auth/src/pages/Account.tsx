import { useEffect, useState } from 'react';
import { Alert, Button, Card, Input, List, Popconfirm, Result, Spin, Tag } from 'antd';
import { MobileOutlined } from '@ant-design/icons';
import { Link, useNavigate } from 'react-router-dom';
import {
  type Authenticator,
  type AuthSessionData,
  completeSMSBinding,
  friendlyError,
  getSession,
  listAuthenticators,
  logout,
  removeAuthenticator,
  startSMSBinding,
} from '../api/auth';

const METHOD_LABELS: Record<string, string> = {
  password: '密码',
  sms: '短信',
  wechat: '微信',
};

export function Account() {
  const navigate = useNavigate();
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

  async function loadAuthenticators() {
    const next = await listAuthenticators();
    setItems(next);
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
      await loadAuthenticators();
    } catch (cause) {
      setError(friendlyError(cause));
    } finally {
      setBinding(false);
    }
  }

  async function handleRemove(authenticatorID: string) {
    setError('');
    setNotice('');
    setRemovingID(authenticatorID);
    try {
      await removeAuthenticator(authenticatorID);
      setNotice('认证器已移除');
      await loadAuthenticators();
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
          subTitle="登录后才能管理密码、短信和微信等登录方式。"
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

      <div className="auth-links">
        <Button type="link" onClick={() => void handleLogout()}>
          退出登录
        </Button>
      </div>
    </Card>
  );
}
