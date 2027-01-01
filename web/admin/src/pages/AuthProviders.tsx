import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Col, Form, Input, Modal, Row, Select, Space, Switch, Table, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import { createAuthProvider, listApplications, listAuthProviders, updateAuthProvider } from '../api/admin';
import type { Application, AuthProvider, AuthProviderInput } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

type ProviderForm = {
  key: string;
  method: string;
  driver: string;
  channel: string;
  application_id: string;
  identity_space: string;
  config: string;
  secret_refs: string;
  enabled: boolean;
};

const methodOptions = [
  { value: 'password', label: 'password' },
  { value: 'sms', label: 'sms' },
  { value: 'wechat', label: 'wechat' },
];

const channelOptions = [
  { value: '', label: '无 / 默认' },
  { value: 'web_qr', label: 'web_qr（网站扫码）' },
  { value: 'official_account_h5', label: 'official_account_h5（公众号 H5）' },
  { value: 'mini_program', label: 'mini_program（小程序）' },
  { value: 'mobile_app', label: 'mobile_app（App）' },
];

const methodLabels: Record<string, string> = {
  password: '密码',
  sms: '短信',
  wechat: '微信',
};

function parseObject(value: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value.trim() || '{}');
  } catch {
    throw new Error(`${label} 必须是合法 JSON`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} 必须是 JSON 对象`);
  }
  return parsed as Record<string, unknown>;
}

function parseSecretRefs(value: string): Record<string, string> {
  const parsed = parseObject(value, 'Secret 引用');
  const result: Record<string, string> = {};
  for (const [key, item] of Object.entries(parsed)) {
    if (typeof item !== 'string') {
      throw new Error('Secret 引用的值必须是环境变量名字符串');
    }
    result[key] = item;
  }
  return result;
}

export function AuthProviders() {
  const { me } = useAdmin();
  const [providers, setProviders] = useState<AuthProvider[]>([]);
  const [applications, setApplications] = useState<Application[]>([]);
  const [methodFilter, setMethodFilter] = useState('');
  const [applicationFilter, setApplicationFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [modal, setModal] = useState<{ mode: 'create' | 'edit'; provider?: AuthProvider } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [togglingId, setTogglingId] = useState('');
  const [form] = Form.useForm<ProviderForm>();

  const loadProviders = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const items = await listAuthProviders({
        method: methodFilter || undefined,
        applicationId: applicationFilter || undefined,
      });
      setProviders(items);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [applicationFilter, methodFilter]);

  const loadApplications = useCallback(async () => {
    try {
      const result = await listApplications({ page: 1, size: 100 });
      setApplications(result.items);
    } catch {
      setApplications([]);
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  useEffect(() => {
    void loadApplications();
  }, [loadApplications]);

  const openCreate = () => {
    form.setFieldsValue({
      key: '',
      method: 'sms',
      driver: 'sms',
      channel: '',
      application_id: '',
      identity_space: '',
      config: '{}',
      secret_refs: '{}',
      enabled: true,
    });
    setModal({ mode: 'create' });
  };

  const openEdit = (provider: AuthProvider) => {
    form.setFieldsValue({
      key: provider.key,
      method: provider.method,
      driver: provider.driver,
      channel: provider.channel,
      application_id: provider.application_id,
      identity_space: provider.identity_space,
      config: JSON.stringify(provider.config ?? {}, null, 2),
      secret_refs: JSON.stringify(provider.secret_refs ?? {}, null, 2),
      enabled: provider.enabled,
    });
    setModal({ mode: 'edit', provider });
  };

  const submit = async () => {
    if (!modal) {
      return;
    }
    const values = await form.validateFields();
    let config: Record<string, unknown>;
    let secretRefs: Record<string, string>;
    try {
      config = parseObject(values.config, 'Config');
      secretRefs = parseSecretRefs(values.secret_refs);
    } catch (cause) {
      message.error(cause instanceof Error ? cause.message : 'JSON 格式错误');
      return;
    }
    const payload: AuthProviderInput = {
      key: values.key.trim(),
      method: values.method,
      driver: values.driver,
      channel: values.channel || '',
      application_id: values.application_id || '',
      identity_space: values.identity_space?.trim() || '',
      config,
      secret_refs: secretRefs,
      enabled: values.enabled,
    };
    setSubmitting(true);
    try {
      if (modal.mode === 'create') {
        await createAuthProvider(payload);
        message.success('认证 Provider 已创建');
      } else if (modal.provider) {
        await updateAuthProvider(modal.provider.id, payload);
        message.success('认证 Provider 已更新');
      }
      setModal(null);
      await loadProviders();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const toggleEnabled = async (provider: AuthProvider, enabled: boolean) => {
    setTogglingId(provider.id);
    try {
      await updateAuthProvider(provider.id, { enabled });
      message.success(enabled ? 'Provider 已启用' : 'Provider 已停用');
      await loadProviders();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setTogglingId('');
    }
  };

  if (!me?.platform_admin) {
    return (
      <>
        <LionPageHeader title="认证 Provider" subtitle="认证方式与上游 Provider 配置" />
        <Alert
          type="warning"
          showIcon
          message="无权限访问"
          description="Provider 配置仅平台管理员可用。"
        />
      </>
    );
  }

  const applicationName = (id: string) => {
    if (!id) {
      return '全局';
    }
    return applications.find((item) => item.app_id === id)?.name ?? id;
  };

  const columns: ColumnsType<AuthProvider> = [
    {
      title: 'Key',
      dataIndex: 'key',
      key: 'key',
      width: 210,
      render: (value: string) => <Text code>{value}</Text>,
    },
    {
      title: '方式',
      key: 'method',
      width: 110,
      render: (_, provider) => (
        <span>
          {methodLabels[provider.method] ?? provider.method}
          <Text type="secondary" style={{ marginLeft: 6 }}>
            {provider.method}
          </Text>
        </span>
      ),
    },
    {
      title: 'Driver / Channel',
      key: 'driver',
      width: 190,
      render: (_, provider) => (
        <span>
          <Text code>{provider.driver}</Text>
          {provider.channel ? <Text type="secondary" style={{ marginLeft: 6 }}>{provider.channel}</Text> : null}
        </span>
      ),
    },
    {
      title: '作用范围',
      key: 'application',
      width: 190,
      render: (_, provider) => (
        <span>
          {provider.application_id ? applicationName(provider.application_id) : '全局'}
          {provider.identity_space ? (
            <div><Text type="secondary">space: {provider.identity_space}</Text></div>
          ) : null}
        </span>
      ),
    },
    {
      title: '状态',
      key: 'enabled',
      width: 110,
      render: (_, provider) => (
        <Switch
          checked={provider.enabled}
          loading={togglingId === provider.id}
          onChange={(checked) => void toggleEnabled(provider, checked)}
          aria-label={`切换 ${provider.key} 启用状态`}
        />
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      key: 'updated_at',
      width: 190,
      render: (value: string) => <Text type="secondary">{formatDateTime(value)}</Text>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, provider) => (
        <Button type="link" size="small" onClick={() => openEdit(provider)}>
          编辑
        </Button>
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="认证 Provider" subtitle="密码、短信、微信等认证方式的上游配置" />
      <Alert
        type="info"
        showIcon
        message="应用专属 Provider 优先于全局 Provider"
        description="Secret 值不会保存在数据库或 API 中；secret_refs 只引用环境变量名。应用需要同时在 allowed_auth_methods 中允许对应认证方式。"
        style={{ marginBottom: 16 }}
      />
      <Space wrap style={{ marginBottom: 16 }}>
        <Select
          allowClear
          style={{ width: 150 }}
          placeholder="按方式筛选"
          value={methodFilter || undefined}
          onChange={(value) => setMethodFilter(value ?? '')}
          options={methodOptions}
        />
        <Select
          allowClear
          style={{ width: 220 }}
          placeholder="按应用筛选"
          value={applicationFilter || undefined}
          onChange={(value) => setApplicationFilter(value ?? '')}
          options={applications.map((item) => ({ value: item.app_id, label: item.name }))}
        />
        <Button icon={<ReloadOutlined />} onClick={() => void loadProviders()} loading={loading}>
          刷新
        </Button>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          新建 Provider
        </Button>
      </Space>
      {error ? <Alert type="error" showIcon message="加载失败" description={error} style={{ marginBottom: 16 }} /> : null}
      <Table<AuthProvider>
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={providers}
        pagination={false}
        locale={{ emptyText: '暂无认证 Provider；可创建全局或应用专属配置。' }}
        scroll={{ x: 1100 }}
      />

      <Modal
        title={modal?.mode === 'create' ? '新建认证 Provider' : '编辑认证 Provider'}
        open={modal !== null}
        onOk={() => void submit()}
        onCancel={() => setModal(null)}
        okText="保存"
        cancelText="取消"
        confirmLoading={submitting}
        width={720}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                label="Key"
                name="key"
                rules={[{ required: true, message: '请输入 Provider Key' }]}
              >
                <Input placeholder="wechat-global" autoComplete="off" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="方式" name="method" rules={[{ required: true }]}>
                <Select
                  options={methodOptions}
                  onChange={(value) => form.setFieldValue('driver', value)}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="Driver" name="driver" rules={[{ required: true }]}>
                <Select options={methodOptions} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="Channel" name="channel">
                <Select options={channelOptions} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="应用范围" name="application_id">
                <Select
                  options={[
                    { value: '', label: '全局' },
                    ...applications.map((item) => ({ value: item.app_id, label: item.name })),
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="Identity Space" name="identity_space">
                <Input placeholder="wechat-op:login" autoComplete="off" />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item
                label="Config"
                name="config"
                extra="非敏感配置 JSON。微信示例：app_id、redirect_uri、scope；短信网关示例：endpoint、auth_header、auth_scheme"
              >
                <Input.TextArea rows={6} spellCheck={false} />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item
                label="Secret 引用"
                name="secret_refs"
                extra='JSON 对象，值为环境变量名。微信示例：{"app_secret":"LIONIAM_WECHAT_APP_SECRET"}；短信示例：{"api_key":"LIONIAM_SMS_API_KEY"}'
              >
                <Input.TextArea rows={4} spellCheck={false} />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item label="启用" name="enabled" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </>
  );
}
