import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Descriptions, Drawer, Form, Input, Modal, Popconfirm, Select, Space, Table, Tabs, Tag,
  Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import {
  approveApplicationRequest, createApplication, createApplicationSecret, createPermission, createResourceType,
  disableApplication, enableApplication, getApplication, listApplicationEvents, listApplicationRequests, listApplicationSecrets,
  listApplications, listPermissions, listResourceTypes, rejectApplicationRequest, revokeApplicationSecret,
  retireApplicationSecret, updateApplication,
} from '../api/admin';
import type {
  AppSecret, Application, ApplicationEvent, ApplicationRequest, ApplicationRequestStatus, Permission, ResourceType,
} from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text, Paragraph } = Typography;

const requestStatusLabel: Record<ApplicationRequestStatus, string> = {
  pending_review: '待审核',
  approved: '已通过',
  rejected: '已拒绝',
  cancelled: '已取消',
};

const requestStatusColor: Record<ApplicationRequestStatus, string> = {
  pending_review: 'gold',
  approved: 'green',
  rejected: 'red',
  cancelled: 'default',
};

const secretStatusLabel: Record<string, string> = {
  active: '有效',
  retired: '退役窗口',
  revoked: '已撤销',
};

type AppForm = {
  name: string;
  slug: string;
  client_type: 'confidential' | 'public';
  token_endpoint_auth_method: string;
  allowed_grant_types: string[];
  allowed_auth_methods: string[];
  redirect_uris: string;
  post_logout_redirect_uris: string;
  allowed_scopes: string;
  claim_policy: string;
  branding: string;
};

type ResourceTypeForm = { key: string; description: string };
type PermissionForm = { resource_key: string; action: string; description: string };

function lines(value: string) {
  return value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
}

function scopes(value: string) {
  return value.split(/[\r\n,]+/).map((item) => item.trim()).filter(Boolean);
}

export function Applications() {
  const { me } = useAdmin();
  const [activeTab, setActiveTab] = useState('apps');
  const [apps, setApps] = useState<Application[]>([]);
  const [appsTotal, setAppsTotal] = useState(0);
  const [appsPage, setAppsPage] = useState(1);
  const [appsSize, setAppsSize] = useState(20);
  const [appsStatus, setAppsStatus] = useState('');
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsError, setAppsError] = useState('');
  const [requests, setRequests] = useState<ApplicationRequest[]>([]);
  const [requestsTotal, setRequestsTotal] = useState(0);
  const [requestsPage, setRequestsPage] = useState(1);
  const [requestsSize, setRequestsSize] = useState(20);
  const [requestsStatus, setRequestsStatus] = useState('pending_review');
  const [requestsLoading, setRequestsLoading] = useState(false);
  const [requestsError, setRequestsError] = useState('');
  const [appModal, setAppModal] = useState<{ mode: 'create' | 'edit'; app?: Application } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [secretReveal, setSecretReveal] = useState<{ title: string; secret: string } | null>(null);
  const [detailApp, setDetailApp] = useState<Application | null>(null);
  const [drawerTab, setDrawerTab] = useState('secrets');
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [drawerError, setDrawerError] = useState('');
  const [secrets, setSecrets] = useState<AppSecret[]>([]);
  const [events, setEvents] = useState<ApplicationEvent[]>([]);
  const [eventsPage, setEventsPage] = useState(1);
  const [eventsSize, setEventsSize] = useState(20);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [eventTypeFilter, setEventTypeFilter] = useState('');
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [resourceTypes, setResourceTypes] = useState<ResourceType[]>([]);
  const [rejectTarget, setRejectTarget] = useState<ApplicationRequest | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [appForm] = Form.useForm<AppForm>();
  const [resourceTypeForm] = Form.useForm<ResourceTypeForm>();
  const [permissionForm] = Form.useForm<PermissionForm>();
  const clientType = Form.useWatch('client_type', appForm);

  const loadApps = useCallback(async () => {
    setAppsLoading(true);
    setAppsError('');
    try {
      const result = await listApplications({ status: appsStatus, page: appsPage, size: appsSize });
      setApps(result.items);
      setAppsTotal(result.meta.total);
    } catch (cause) {
      setAppsError(errorMessage(cause));
    } finally {
      setAppsLoading(false);
    }
  }, [appsPage, appsSize, appsStatus]);

  const loadRequests = useCallback(async () => {
    setRequestsLoading(true);
    setRequestsError('');
    try {
      const result = await listApplicationRequests({ status: requestsStatus, page: requestsPage, size: requestsSize });
      setRequests(result.items);
      setRequestsTotal(result.meta.total);
    } catch (cause) {
      setRequestsError(errorMessage(cause));
    } finally {
      setRequestsLoading(false);
    }
  }, [requestsPage, requestsSize, requestsStatus]);

  useEffect(() => {
    void loadApps();
  }, [loadApps]);

  useEffect(() => {
    void loadRequests();
  }, [loadRequests]);

  const openCreate = () => {
    appForm.setFieldsValue({
      name: '', slug: '', client_type: 'confidential', token_endpoint_auth_method: 'client_secret_post',
      allowed_grant_types: ['authorization_code', 'refresh_token'], allowed_auth_methods: ['password'],
      redirect_uris: '',
      post_logout_redirect_uris: '', allowed_scopes: 'openid\nprofile',
      claim_policy: '{\n  "id_token": ["name"],\n  "userinfo": ["name", "email"]\n}',
      branding: '{}',
    });
    setAppModal({ mode: 'create' });
  };

  const openEdit = (app: Application) => {
    appForm.setFieldsValue({
      name: app.name,
      slug: app.slug,
      client_type: app.client_type ?? 'confidential',
      token_endpoint_auth_method: app.token_endpoint_auth_method ?? '',
      allowed_grant_types: app.allowed_grant_types,
      allowed_auth_methods: app.allowed_auth_methods ?? ['password'],
      redirect_uris: app.redirect_uris.join('\n'),
      post_logout_redirect_uris: app.post_logout_redirect_uris.join('\n'),
      allowed_scopes: app.allowed_scopes.join('\n'),
      claim_policy: JSON.stringify(app.claim_policy ?? {}, null, 2),
      branding: JSON.stringify(app.branding ?? {}, null, 2),
    });
    setAppModal({ mode: 'edit', app });
  };

  const submitApp = async () => {
    if (!appModal) {
      return;
    }
    const values = await appForm.validateFields();
    let branding: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(values.branding || '{}');
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('branding must be an object');
      }
      branding = parsed as Record<string, unknown>;
    } catch {
      appForm.setFields([{ name: 'branding', errors: ['branding 必须是 JSON 对象'] }]);
      return;
    }
    let claimPolicy: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(values.claim_policy || '{}');
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('claim policy must be an object');
      }
      claimPolicy = parsed as Record<string, unknown>;
    } catch {
      appForm.setFields([{ name: 'claim_policy', errors: ['claim_policy 必须是 JSON 对象'] }]);
      return;
    }
    setSubmitting(true);
    try {
      if (appModal.mode === 'create') {
        const result = await createApplication({
          name: values.name,
          slug: values.slug,
          client_type: values.client_type,
          token_endpoint_auth_method: values.token_endpoint_auth_method || undefined,
          allowed_grant_types: values.allowed_grant_types,
          allowed_auth_methods: values.allowed_auth_methods,
          redirect_uris: lines(values.redirect_uris),
          post_logout_redirect_uris: lines(values.post_logout_redirect_uris),
          allowed_scopes: scopes(values.allowed_scopes),
          claim_policy: claimPolicy,
          branding,
        });
        message.success('应用已创建');
        setAppModal(null);
        if (result.app_secret) {
          setSecretReveal({ title: '应用已创建：保存客户端密钥', secret: result.app_secret });
        }
        await loadApps();
      } else if (appModal.app) {
        await updateApplication(appModal.app.app_id, {
          name: values.name,
          token_endpoint_auth_method: values.token_endpoint_auth_method || undefined,
          allowed_grant_types: values.allowed_grant_types,
          allowed_auth_methods: values.allowed_auth_methods,
          redirect_uris: lines(values.redirect_uris),
          post_logout_redirect_uris: lines(values.post_logout_redirect_uris),
          allowed_scopes: scopes(values.allowed_scopes),
          claim_policy: claimPolicy,
          branding,
        });
        message.success('应用已更新');
        setAppModal(null);
        await loadApps();
        if (detailApp?.app_id === appModal.app.app_id) {
          const updated = await getApplication(appModal.app.app_id);
          setDetailApp(updated);
        }
      }
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const openDetail = async (app: Application) => {
    setDetailApp(app);
    setDrawerTab('secrets');
    setDrawerError('');
    setEventsPage(1);
    setEventTypeFilter('');
    setEventsTotal(0);
    setDrawerLoading(true);
    try {
      const [secretList, eventPage, permissionList, resourceTypeList] = await Promise.all([
        listApplicationSecrets(app.app_id),
        listApplicationEvents(app.app_id, { page: 1, size: eventsSize }),
        listPermissions({ appId: app.app_id }),
        listResourceTypes(app.app_id),
      ]);
      setSecrets(secretList);
      setEvents(eventPage.items);
      setEventsTotal(eventPage.meta.total);
      setPermissions(permissionList);
      setResourceTypes(resourceTypeList);
      resourceTypeForm.resetFields();
      permissionForm.resetFields();
    } catch (cause) {
      setDrawerError(errorMessage(cause));
    } finally {
      setDrawerLoading(false);
    }
  };

  const loadEventHistory = async (page: number, size: number, eventType: string) => {
    if (!detailApp) {
      return;
    }
    setDrawerLoading(true);
    setDrawerError('');
    try {
      const result = await listApplicationEvents(detailApp.app_id, {
        page, size, event_type: eventType.trim() || undefined,
      });
      setEvents(result.items);
      setEventsTotal(result.meta.total);
    } catch (cause) {
      setDrawerError(errorMessage(cause));
    } finally {
      setDrawerLoading(false);
    }
  };

  const reloadSecrets = async (appId: string) => {
    setSecrets(await listApplicationSecrets(appId));
  };

  const handleAppStatus = async (app: Application, action: 'enable' | 'disable') => {
    try {
      if (action === 'enable') {
        await enableApplication(app.app_id);
        message.success('应用已启用');
      } else {
        await disableApplication(app.app_id);
        message.success('应用已禁用，其访问令牌校验失败');
      }
      await loadApps();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const handleCreateSecret = async (app: Application) => {
    try {
      const result = await createApplicationSecret(app.app_id);
      setSecretReveal({ title: '新的客户端密钥', secret: result.app_secret });
      await reloadSecrets(app.app_id);
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const handleSecretStatus = async (app: Application, secret: AppSecret, action: 'retire' | 'revoke') => {
    try {
      if (action === 'retire') {
        await retireApplicationSecret(app.app_id, secret.id);
        message.success('密钥已进入退役窗口');
      } else {
        await revokeApplicationSecret(app.app_id, secret.id);
        message.success('密钥已撤销');
      }
      await reloadSecrets(app.app_id);
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const submitResourceType = async () => {
    if (!detailApp) {
      return;
    }
    const values = await resourceTypeForm.validateFields();
    setSubmitting(true);
    try {
      const created = await createResourceType(detailApp.app_id, {
        key: values.key.trim(), description: values.description?.trim() || undefined,
      });
      message.success('资源类型已登记');
      resourceTypeForm.resetFields();
      setResourceTypes((current) => [...current, created].sort((a, b) => a.key.localeCompare(b.key)));
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const submitPermission = async () => {
    if (!detailApp) {
      return;
    }
    const values = await permissionForm.validateFields();
    const resourceType = values.resource_key;
    const permissionKey = `${detailApp.slug}.${resourceType}.${values.action.trim()}`;
    setSubmitting(true);
    try {
      const created = await createPermission(detailApp.app_id, {
        permission_key: permissionKey,
        resource_type: `${detailApp.slug}.${resourceType}`,
        action: values.action.trim(),
        description: values.description?.trim() || undefined,
      });
      message.success('权限目录条目已登记');
      permissionForm.resetFields();
      setPermissions((current) => [...current, created].sort((a, b) => a.permission_key.localeCompare(b.permission_key)));
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const submitApproveRequest = async (request: ApplicationRequest) => {
    try {
      const result = await approveApplicationRequest(request.id);
      message.success('接入申请已通过，应用已创建');
      if (result.app_secret) {
        setSecretReveal({ title: '接入申请已通过：保存客户端密钥', secret: result.app_secret });
      }
      await loadRequests();
      await loadApps();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const submitRejectRequest = async () => {
    if (!rejectTarget) {
      return;
    }
    if (!rejectReason.trim()) {
      message.warning('请填写拒绝原因');
      return;
    }
    setSubmitting(true);
    try {
      await rejectApplicationRequest(rejectTarget.id, rejectReason.trim());
      message.success('接入申请已拒绝');
      setRejectTarget(null);
      setRejectReason('');
      await loadRequests();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  if (!me?.platform_admin) {
    return (
      <>
        <LionPageHeader title="应用" subtitle="应用、凭据、接入申请与权限目录" />
        <Alert type="warning" showIcon message="无权限访问" description="应用管理仅平台管理员可用。" />
      </>
    );
  }

  const appColumns: ColumnsType<Application> = [
    {
      title: '应用',
      key: 'app',
      render: (_, app) => (
        <Space direction="vertical" size={2}>
          <Space>
            <Text strong>{app.name}</Text>
            {app.is_system ? <Tag>系统应用</Tag> : null}
          </Space>
          <Text type="secondary">{app.slug}</Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (value: string) => <Tag color={value === 'active' ? 'green' : 'red'}>{value === 'active' ? '正常' : '已禁用'}</Tag>,
    },
    {
      title: '客户端',
      key: 'client',
      width: 220,
      render: (_, app) => (
        <Space direction="vertical" size={2}>
          <Text>{app.client_type || '—'}</Text>
          <Text type="secondary">{app.token_endpoint_auth_method || '—'}</Text>
        </Space>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 260,
      render: (_, app) => (
        <Space wrap>
          <Button type="link" size="small" onClick={() => void openDetail(app)}>详情</Button>
          {!app.is_system ? (
            <>
              <Button type="link" size="small" onClick={() => openEdit(app)}>编辑</Button>
              {app.status === 'active' ? (
                <Popconfirm
                  title="禁用该应用？"
                  description="禁用后该应用的访问令牌校验将立即失败，客户端无法继续认证。"
                  okButtonProps={{ danger: true }}
                  onConfirm={() => void handleAppStatus(app, 'disable')}
                >
                  <Button type="link" size="small" danger>禁用</Button>
                </Popconfirm>
              ) : (
                <Popconfirm
                  title="启用该应用？"
                  description="启用后应用可以重新认证并获取令牌。"
                  onConfirm={() => void handleAppStatus(app, 'enable')}
                >
                  <Button type="link" size="small">启用</Button>
                </Popconfirm>
              )}
            </>
          ) : null}
        </Space>
      ),
    },
  ];

  const requestColumns: ColumnsType<ApplicationRequest> = [
    {
      title: '申请',
      key: 'request',
      render: (_, request) => (
        <Space direction="vertical" size={2}>
          <Text strong>{request.name}</Text>
          <Text type="secondary">{request.slug}</Text>
        </Space>
      ),
    },
    {
      title: '申请人',
      dataIndex: 'applicant_user_id',
      key: 'applicant',
      width: 250,
      render: (value: string) => <Text copyable>{value}</Text>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (value: ApplicationRequestStatus) => (
        <Tag color={requestStatusColor[value]}>{requestStatusLabel[value]}</Tag>
      ),
    },
    {
      title: '提交时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, request) => (
        request.status === 'pending_review' ? (
          <Space>
            <Button type="link" size="small" onClick={() => void submitApproveRequest(request)}>通过</Button>
            <Button type="link" size="small" danger onClick={() => {
              setRejectTarget(request);
              setRejectReason('');
            }}>拒绝</Button>
          </Space>
        ) : <Text type="secondary">—</Text>
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="应用" subtitle="应用、凭据、接入申请与权限目录" />
      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'apps',
            label: '应用列表',
            children: (
              <>
                <Space wrap style={{ marginBottom: 16 }}>
                  <Select
                    style={{ width: 130 }}
                    value={appsStatus}
                    options={[
                      { value: '', label: '全部状态' },
                      { value: 'active', label: '正常' },
                      { value: 'disabled', label: '已禁用' },
                    ]}
                    onChange={(value) => {
                      setAppsStatus(value);
                      setAppsPage(1);
                    }}
                    aria-label="应用状态筛选"
                  />
                  <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>创建应用</Button>
                  <Button onClick={() => void loadApps()}>刷新</Button>
                </Space>
                {appsError ? (
                  <Alert type="error" showIcon message="应用列表加载失败" description={appsError} style={{ marginBottom: 16 }} />
                ) : null}
                <Table
                  rowKey="app_id"
                  loading={appsLoading}
                  columns={appColumns}
                  dataSource={apps}
                  scroll={{ x: 1050 }}
                  pagination={{
                    current: appsPage,
                    pageSize: appsSize,
                    total: appsTotal,
                    showSizeChanger: true,
                    showTotal: (value) => `共 ${value} 条`,
                    onChange: (nextPage, nextSize) => {
                      setAppsPage(nextPage);
                      setAppsSize(nextSize);
                    },
                  }}
                />
              </>
            ),
          },
          {
            key: 'requests',
            label: '接入申请',
            children: (
              <>
                <Space wrap style={{ marginBottom: 16 }}>
                  <Select
                    style={{ width: 130 }}
                    value={requestsStatus}
                    options={[
                      { value: '', label: '全部状态' },
                      { value: 'pending_review', label: '待审核' },
                      { value: 'approved', label: '已通过' },
                      { value: 'rejected', label: '已拒绝' },
                      { value: 'cancelled', label: '已取消' },
                    ]}
                    onChange={(value) => {
                      setRequestsStatus(value);
                      setRequestsPage(1);
                    }}
                    aria-label="接入申请状态筛选"
                  />
                  <Button onClick={() => void loadRequests()}>刷新</Button>
                </Space>
                {requestsError ? (
                  <Alert type="error" showIcon message="接入申请加载失败" description={requestsError} style={{ marginBottom: 16 }} />
                ) : null}
                <Table
                  rowKey="id"
                  loading={requestsLoading}
                  columns={requestColumns}
                  dataSource={requests}
                  scroll={{ x: 900 }}
                  pagination={{
                    current: requestsPage,
                    pageSize: requestsSize,
                    total: requestsTotal,
                    showSizeChanger: true,
                    showTotal: (value) => `共 ${value} 条`,
                    onChange: (nextPage, nextSize) => {
                      setRequestsPage(nextPage);
                      setRequestsSize(nextSize);
                    },
                  }}
                />
              </>
            ),
          },
        ]}
      />

      <Drawer
        title={detailApp ? `应用详情 · ${detailApp.name}` : '应用详情'}
        width={720}
        open={Boolean(detailApp)}
        onClose={() => setDetailApp(null)}
      >
        {drawerError ? (
          <Alert type="error" showIcon message="应用详情加载失败" description={drawerError} style={{ marginBottom: 16 }} />
        ) : null}
        {detailApp ? (
          <>
            <Descriptions column={1} size="small" bordered style={{ marginBottom: 16 }}>
              <Descriptions.Item label="应用 ID"><Text copyable>{detailApp.app_id}</Text></Descriptions.Item>
              <Descriptions.Item label="Slug">{detailApp.slug}</Descriptions.Item>
              <Descriptions.Item label="客户端类型">{detailApp.client_type || '—'}</Descriptions.Item>
              <Descriptions.Item label="Token 认证方式">{detailApp.token_endpoint_auth_method || '—'}</Descriptions.Item>
              <Descriptions.Item label="Grant Types">{detailApp.allowed_grant_types.join(', ') || '—'}</Descriptions.Item>
              <Descriptions.Item label="Allowed Auth Methods">
                {detailApp.allowed_auth_methods?.join(', ') || '—'}
              </Descriptions.Item>
              <Descriptions.Item label="Scopes">{detailApp.allowed_scopes.join(', ') || '—'}</Descriptions.Item>
              <Descriptions.Item label="Claim 策略">
                <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                  {JSON.stringify(detailApp.claim_policy ?? {}, null, 2)}
                </pre>
              </Descriptions.Item>
              <Descriptions.Item label="Redirect URIs">{detailApp.redirect_uris.join(', ') || '—'}</Descriptions.Item>
              <Descriptions.Item label="Post Logout URIs">{detailApp.post_logout_redirect_uris.join(', ') || '—'}</Descriptions.Item>
            </Descriptions>
            <Tabs
              activeKey={drawerTab}
              onChange={setDrawerTab}
              items={[
                {
                  key: 'secrets',
                  label: '凭据',
                  children: (
                    <>
                      {detailApp.client_type === 'confidential' ? (
                        <Button
                          type="primary"
                          style={{ marginBottom: 16 }}
                          onClick={() => void handleCreateSecret(detailApp)}
                        >
                          新建密钥
                        </Button>
                      ) : (
                        <Alert type="info" showIcon message="公开客户端不使用 app_secret" />
                      )}
                      <Table
                        rowKey="id"
                        loading={drawerLoading}
                        dataSource={secrets}
                        pagination={false}
                        size="small"
                        columns={[
                          {
                            title: '前缀',
                            dataIndex: 'secret_prefix',
                            key: 'secret_prefix',
                            render: (value: string) => <Text code>{value}</Text>,
                          },
                          {
                            title: '状态',
                            dataIndex: 'status',
                            key: 'status',
                            render: (value: string) => <Tag>{secretStatusLabel[value] ?? value}</Tag>,
                          },
                          {
                            title: '创建时间',
                            dataIndex: 'created_at',
                            key: 'created_at',
                            render: (value: string) => formatDateTime(value),
                          },
                          {
                            title: '操作',
                            key: 'actions',
                            render: (_, secret: AppSecret) => (
                              secret.status === 'active' ? (
                                <Space>
                                  <Popconfirm
                                    title="退役该密钥？"
                                    description="进入退役窗口后，旧密钥是否还能认证取决于窗口配置。"
                                    onConfirm={() => void handleSecretStatus(detailApp, secret, 'retire')}
                                  >
                                    <Button type="link" size="small">退役</Button>
                                  </Popconfirm>
                                  <Popconfirm
                                    title="撤销该密钥？"
                                    description="撤销后该密钥立即无法用于客户端认证。"
                                    okButtonProps={{ danger: true }}
                                    onConfirm={() => void handleSecretStatus(detailApp, secret, 'revoke')}
                                  >
                                    <Button type="link" size="small" danger>撤销</Button>
                                  </Popconfirm>
                                </Space>
                              ) : <Text type="secondary">—</Text>
                            ),
                          },
                        ]}
                      />
                    </>
                  ),
                },
                {
                  key: 'events',
                  label: '事件历史',
                  children: (
                    <>
                      <Space style={{ marginBottom: 12 }} wrap>
                        <Input
                          allowClear
                          placeholder="事件类型，例如 application.created"
                          value={eventTypeFilter}
                          onChange={(event) => setEventTypeFilter(event.target.value)}
                          onPressEnter={() => {
                            setEventsPage(1);
                            void loadEventHistory(1, eventsSize, eventTypeFilter);
                          }}
                          style={{ width: 320 }}
                        />
                        <Button
                          onClick={() => {
                            setEventsPage(1);
                            void loadEventHistory(1, eventsSize, eventTypeFilter);
                          }}
                        >
                          查询
                        </Button>
                        <Button
                          onClick={() => {
                            setEventTypeFilter('');
                            setEventsPage(1);
                            void loadEventHistory(1, eventsSize, '');
                          }}
                        >
                          重置
                        </Button>
                      </Space>
                      <Table
                        rowKey="event_id"
                        loading={drawerLoading}
                        dataSource={events}
                        pagination={{
                          current: eventsPage,
                          pageSize: eventsSize,
                          total: eventsTotal,
                          showSizeChanger: true,
                          onChange: (page, size) => {
                            setEventsPage(page);
                            setEventsSize(size);
                            void loadEventHistory(page, size, eventTypeFilter);
                          },
                        }}
                        size="small"
                        expandable={{
                          expandedRowRender: (record: ApplicationEvent) => (
                            <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                              {JSON.stringify(record.payload, null, 2)}
                            </pre>
                          ),
                        }}
                        columns={[
                          { title: '事件类型', dataIndex: 'event_type', key: 'event_type' },
                          {
                            title: '发生时间', dataIndex: 'occurred_at', key: 'occurred_at',
                            render: (value: string) => formatDateTime(value),
                          },
                          {
                            title: '投影时间', dataIndex: 'projected_at', key: 'projected_at',
                            render: (value: string) => formatDateTime(value),
                          },
                        ]}
                      />
                    </>
                  ),
                },
                {
                  key: 'catalog',
                  label: '权限目录',
                  children: (
                    <Tabs
                      size="small"
                      items={[
                        {
                          key: 'permissions',
                          label: '权限',
                          children: (
                            <>
                              <Form form={permissionForm} layout="inline" style={{ marginBottom: 16, rowGap: 8 }}>
                                <Form.Item name="resource_key" rules={[{ required: true, message: '资源类型' }]}>
                                  <Select
                                    style={{ width: 160 }}
                                    placeholder="资源类型"
                                    options={resourceTypes.map((item) => ({ value: item.key, label: item.key }))}
                                  />
                                </Form.Item>
                                <Form.Item name="action" rules={[{ required: true, message: 'action' }]}>
                                  <Input placeholder="action" style={{ width: 130 }} />
                                </Form.Item>
                                <Form.Item name="description">
                                  <Input placeholder="描述（可选）" style={{ width: 180 }} />
                                </Form.Item>
                                <Form.Item>
                                  <Button type="primary" loading={submitting} onClick={() => void submitPermission()}>
                                    登记权限
                                  </Button>
                                </Form.Item>
                              </Form>
                              <Table
                                rowKey="id"
                                loading={drawerLoading}
                                dataSource={permissions}
                                pagination={false}
                                size="small"
                                columns={[
                                  { title: '权限键', dataIndex: 'permission_key', key: 'permission_key' },
                                  { title: 'Action', dataIndex: 'action', key: 'action', width: 110 },
                                  { title: '描述', dataIndex: 'description', key: 'description' },
                                ]}
                              />
                            </>
                          ),
                        },
                        {
                          key: 'resource-types',
                          label: '资源类型',
                          children: (
                            <>
                              <Form form={resourceTypeForm} layout="inline" style={{ marginBottom: 16, rowGap: 8 }}>
                                <Form.Item name="key" rules={[{ required: true, message: '资源类型 key' }]}>
                                  <Input placeholder="资源类型 key" style={{ width: 180 }} />
                                </Form.Item>
                                <Form.Item name="description">
                                  <Input placeholder="描述（可选）" style={{ width: 220 }} />
                                </Form.Item>
                                <Form.Item>
                                  <Button type="primary" loading={submitting} onClick={() => void submitResourceType()}>
                                    登记资源类型
                                  </Button>
                                </Form.Item>
                              </Form>
                              <Table
                                rowKey="id"
                                loading={drawerLoading}
                                dataSource={resourceTypes}
                                pagination={false}
                                size="small"
                                columns={[
                                  { title: 'Key', dataIndex: 'key', key: 'key' },
                                  { title: '描述', dataIndex: 'description', key: 'description' },
                                  {
                                    title: '创建时间', dataIndex: 'created_at', key: 'created_at',
                                    render: (value: string) => formatDateTime(value),
                                  },
                                ]}
                              />
                            </>
                          ),
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
          </>
        ) : null}
      </Drawer>

      <Modal
        title={appModal?.mode === 'edit' ? '编辑应用' : '创建应用'}
        open={Boolean(appModal)}
        confirmLoading={submitting}
        onOk={() => void submitApp()}
        onCancel={() => setAppModal(null)}
        okText={appModal?.mode === 'edit' ? '保存' : '创建'}
        cancelText="取消"
        width={680}
      >
        <Form
          form={appForm}
          layout="vertical"
          onValuesChange={(changed: Partial<AppForm>) => {
            if (changed.client_type) {
              appForm.setFieldsValue({
                token_endpoint_auth_method: changed.client_type === 'public' ? 'none' : 'client_secret_post',
              });
            }
          }}
        >
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请输入应用名称' }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item
            name="slug"
            label="Slug"
            rules={appModal?.mode === 'create' ? [{ required: true, message: '请输入 slug' }] : []}
            extra="应用权限键前缀，创建后不可修改。"
          >
            <Input maxLength={64} disabled={appModal?.mode === 'edit'} />
          </Form.Item>
          <Form.Item name="client_type" label="客户端类型" rules={[{ required: true }]}>
            <Select
              disabled={appModal?.mode === 'edit'}
              options={[
                { value: 'confidential', label: 'confidential（服务端/可持密钥）' },
                { value: 'public', label: 'public（浏览器/无密钥）' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="token_endpoint_auth_method"
            label="Token 认证方式"
            rules={[{ required: Boolean(clientType) }]}
          >
            <Select
              options={clientType === 'public'
                ? [{ value: 'none', label: 'none' }]
                : [
                    { value: 'client_secret_basic', label: 'client_secret_basic' },
                    { value: 'client_secret_post', label: 'client_secret_post' },
                  ]}
            />
          </Form.Item>
          <Form.Item name="allowed_grant_types" label="Grant Types" rules={[{ required: true }]}>
            <Select
              mode="multiple"
              options={[
                { value: 'authorization_code', label: 'authorization_code' },
                { value: 'refresh_token', label: 'refresh_token' },
                { value: 'client_credentials', label: 'client_credentials' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="allowed_auth_methods"
            label="Allowed Auth Methods"
            rules={[{ required: true, min: 1, message: '至少选择一种认证方式' }]}
            extra="认证 Provider 必须与应用允许的认证方式匹配；默认仅密码。"
          >
            <Select
              mode="multiple"
              options={[
                { value: 'password', label: 'password（密码）' },
                { value: 'sms', label: 'sms（短信验证码）' },
                { value: 'wechat', label: 'wechat（微信）' },
              ]}
            />
          </Form.Item>
          <Form.Item name="redirect_uris" label="Redirect URIs（每行一个）">
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item name="post_logout_redirect_uris" label="Post Logout Redirect URIs（每行一个）">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item name="allowed_scopes" label="Allowed Scopes（换行或逗号分隔）">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item
            name="claim_policy"
            label="Claim Policy（JSON 对象）"
            extra="当前仅支持 name、email；email 仅在已验证时释放。未知 claim 会被后端拒绝。"
          >
            <Input.TextArea rows={4} />
          </Form.Item>
          <Form.Item name="branding" label="Branding（JSON 对象）">
            <Input.TextArea rows={4} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={secretReveal?.title || '客户端密钥'}
        open={Boolean(secretReveal)}
        footer={<Button type="primary" onClick={() => setSecretReveal(null)}>我已保存</Button>}
        onCancel={() => setSecretReveal(null)}
        closable={false}
        maskClosable={false}
      >
        <Alert
          type="warning"
          showIcon
          message="密钥仅展示一次"
          description="关闭后无法再次查看；请立即复制并安全保存，不要粘贴到日志或聊天记录。"
          style={{ marginBottom: 16 }}
        />
        {secretReveal ? (
          <>
            <Text strong>应用密钥</Text>
            <Paragraph copyable={{ text: secretReveal.secret }} code style={{ marginTop: 8 }}>
              {secretReveal.secret}
            </Paragraph>
          </>
        ) : null}
      </Modal>

      <Modal
        title="拒绝接入申请"
        open={Boolean(rejectTarget)}
        confirmLoading={submitting}
        onOk={() => void submitRejectRequest()}
        onCancel={() => setRejectTarget(null)}
        okText="拒绝"
        okButtonProps={{ danger: true }}
        cancelText="取消"
      >
        {rejectTarget ? <Text type="secondary">{rejectTarget.name}（{rejectTarget.slug}）</Text> : null}
        <Input.TextArea
          style={{ marginTop: 12 }}
          rows={4}
          maxLength={500}
          showCount
          value={rejectReason}
          onChange={(event) => setRejectReason(event.target.value)}
          placeholder="填写拒绝原因"
        />
      </Modal>
    </>
  );
}
