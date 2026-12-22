import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Card, Descriptions, Form, Input, Modal, Select, Space, Spin, Table, Tabs, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@dmt/lionui-react';
import { errorMessage } from '../api/client';
import {
  createTenant, getTenant, listTenants, listTenantRoles, updateTenant,
} from '../api/admin';
import type { Role, Tenant, TenantStatus } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';
import { TenantInvitations } from './TenantInvitations';
import { TenantMembers } from './TenantMembers';

const { Text } = Typography;

const statusLabel: Record<TenantStatus, string> = {
  active: '正常',
  disabled: '已禁用',
  pending_deletion: '待注销',
  deleted: '已注销',
};

const statusColor: Record<TenantStatus, string> = {
  active: 'green',
  disabled: 'red',
  pending_deletion: 'orange',
  deleted: 'default',
};

type TenantForm = {
  name: string;
  slug: string;
  status: 'active' | 'disabled';
  settings: string;
};

type TenantModalState = { mode: 'create' | 'edit'; tenant?: Tenant } | null;

export function Tenants() {
  const { me, selectedTenantId, setSelectedTenantId, refresh } = useAdmin();
  const isPlatform = Boolean(me?.platform_admin);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tenantTotal, setTenantTotal] = useState(0);
  const [tenantPage, setTenantPage] = useState(1);
  const [tenantSize, setTenantSize] = useState(20);
  const [tenantStatusFilter, setTenantStatusFilter] = useState('');
  const [tenantsLoading, setTenantsLoading] = useState(false);
  const [tenantsError, setTenantsError] = useState('');
  const [detail, setDetail] = useState<Tenant | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [roles, setRoles] = useState<Role[]>([]);
  const [rolesLoading, setRolesLoading] = useState(false);
  const [rolesError, setRolesError] = useState('');
  const [tenantModal, setTenantModal] = useState<TenantModalState>(null);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm<TenantForm>();

  const loadTenants = useCallback(async () => {
    if (!isPlatform) {
      setTenants([]);
      setTenantTotal(0);
      return;
    }
    setTenantsLoading(true);
    setTenantsError('');
    try {
      const result = await listTenants({ status: tenantStatusFilter, page: tenantPage, size: tenantSize });
      setTenants(result.items);
      setTenantTotal(result.meta.total);
    } catch (cause) {
      setTenantsError(errorMessage(cause));
    } finally {
      setTenantsLoading(false);
    }
  }, [isPlatform, tenantPage, tenantSize, tenantStatusFilter]);

  useEffect(() => {
    void loadTenants();
  }, [loadTenants]);

  const loadDetail = useCallback(async () => {
    if (!selectedTenantId) {
      setDetail(null);
      setRoles([]);
      return;
    }
    setDetailLoading(true);
    setDetailError('');
    setRolesError('');
    setRolesLoading(true);
    try {
      const tenant = await getTenant(selectedTenantId);
      setDetail(tenant);
    } catch (cause) {
      setDetailError(errorMessage(cause));
      setDetail(null);
    } finally {
      setDetailLoading(false);
    }
    try {
      const roleResult = await listTenantRoles(selectedTenantId, { page: 1, size: 100 });
      setRoles(roleResult.items);
    } catch (cause) {
      setRoles([]);
      setRolesError(errorMessage(cause));
    } finally {
      setRolesLoading(false);
    }
  }, [selectedTenantId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const openCreate = () => {
    form.setFieldsValue({ name: '', slug: '', status: 'active', settings: '{}' });
    setTenantModal({ mode: 'create' });
  };

  const openEdit = (tenant: Tenant) => {
    form.setFieldsValue({
      name: tenant.name,
      slug: tenant.slug,
      status: tenant.status === 'disabled' ? 'disabled' : 'active',
      settings: JSON.stringify(tenant.settings ?? {}, null, 2),
    });
    setTenantModal({ mode: 'edit', tenant });
  };

  const submitTenant = async () => {
    if (!tenantModal) {
      return;
    }
    const values = await form.validateFields();
    let settings: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(values.settings || '{}');
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('settings must be a JSON object');
      }
      settings = parsed as Record<string, unknown>;
    } catch {
      form.setFields([{ name: 'settings', errors: ['settings 必须是 JSON 对象'] }]);
      return;
    }
    setSubmitting(true);
    try {
      if (tenantModal.mode === 'create') {
        const created = await createTenant({ name: values.name, slug: values.slug, settings });
        message.success('租户已创建');
        setTenantModal(null);
        setSelectedTenantId(created.id);
        await refresh();
        await loadTenants();
      } else if (tenantModal.tenant) {
        await updateTenant(tenantModal.tenant.id, {
          name: values.name,
          status: values.status,
          settings,
        });
        message.success('租户已更新');
        setTenantModal(null);
        await loadTenants();
        if (tenantModal.tenant.id === selectedTenantId) {
          await loadDetail();
        }
      }
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  if (!isPlatform && !selectedTenantId) {
    return (
      <>
        <LionPageHeader title="租户" subtitle="租户、成员与邀请" />
        <Alert type="warning" showIcon message="请先选择租户" description="当前管理员没有可管理的租户。" />
      </>
    );
  }

  const tenantColumns: ColumnsType<Tenant> = [
    {
      title: '租户',
      key: 'tenant',
      render: (_, tenant) => (
        <Space direction="vertical" size={2}>
          <Text strong>{tenant.name}</Text>
          <Text type="secondary">{tenant.slug}</Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (value: TenantStatus) => <Tag color={statusColor[value]}>{statusLabel[value]}</Tag>,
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
      width: 180,
      render: (_, tenant) => (
        <Space>
          <Button type="link" size="small" onClick={() => setSelectedTenantId(tenant.id)}>
            设为当前
          </Button>
          <Button type="link" size="small" onClick={() => openEdit(tenant)}>
            编辑
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="租户" subtitle="租户、成员与邀请" />
      {!isPlatform && selectedTenantId ? (
        <Alert
          type="info"
          showIcon
          message="当前为租户管理员视图"
          description="可在顶部切换可管理租户；成员与邀请操作最终由服务端权限校验。"
          style={{ marginBottom: 16 }}
        />
      ) : null}

      {isPlatform ? (
        <Card
          title="租户列表"
          style={{ marginBottom: 16 }}
          extra={(
            <Space>
              <Select
                style={{ width: 130 }}
                value={tenantStatusFilter}
                options={[
                  { value: '', label: '全部状态' },
                  { value: 'active', label: '正常' },
                  { value: 'disabled', label: '已禁用' },
                  { value: 'pending_deletion', label: '待注销' },
                  { value: 'deleted', label: '已注销' },
                ]}
                onChange={(value) => {
                  setTenantStatusFilter(value);
                  setTenantPage(1);
                }}
                aria-label="租户状态筛选"
              />
              <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
                创建租户
              </Button>
            </Space>
          )}
        >
          {tenantsError ? (
            <Alert type="error" showIcon message="租户列表加载失败" description={tenantsError} style={{ marginBottom: 16 }} />
          ) : null}
          <Table
            rowKey="id"
            loading={tenantsLoading}
            columns={tenantColumns}
            dataSource={tenants}
            scroll={{ x: 800 }}
            pagination={{
              current: tenantPage,
              pageSize: tenantSize,
              total: tenantTotal,
              showSizeChanger: true,
              showTotal: (value) => `共 ${value} 条`,
              onChange: (nextPage, nextSize) => {
                setTenantPage(nextPage);
                setTenantSize(nextSize);
              },
            }}
          />
        </Card>
      ) : null}

      <Card
        title="当前租户"
        loading={detailLoading}
        style={{ marginBottom: 16 }}
        extra={detail ? (
          isPlatform ? <Button onClick={() => openEdit(detail)}>编辑租户</Button> : null
        ) : null}
      >
        {detailError ? (
          <Alert type="error" showIcon message="租户详情加载失败" description={detailError} />
        ) : detail ? (
          <Descriptions column={{ xs: 1, sm: 2 }} size="small">
            <Descriptions.Item label="名称">{detail.name}</Descriptions.Item>
            <Descriptions.Item label="Slug">{detail.slug}</Descriptions.Item>
            <Descriptions.Item label="状态">
              <Tag color={statusColor[detail.status]}>{statusLabel[detail.status]}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label="创建时间">{formatDateTime(detail.created_at)}</Descriptions.Item>
            <Descriptions.Item label="更新时间">{formatDateTime(detail.updated_at)}</Descriptions.Item>
            <Descriptions.Item label="设置">
              <Text code>{JSON.stringify(detail.settings ?? {})}</Text>
            </Descriptions.Item>
          </Descriptions>
        ) : (
          <Text type="secondary">请选择租户。</Text>
        )}
      </Card>

      {selectedTenantId ? (
        <>
          {rolesError ? (
            <Alert type="warning" showIcon message="角色列表加载失败" description={rolesError} style={{ marginBottom: 16 }} />
          ) : null}
          <Spin spinning={rolesLoading}>
            <Card>
              <Tabs
                items={[
                  {
                    key: 'members',
                    label: '成员',
                    children: <TenantMembers tenantId={selectedTenantId} roles={roles} />,
                  },
                  {
                    key: 'invitations',
                    label: '邀请',
                    children: <TenantInvitations tenantId={selectedTenantId} roles={roles} />,
                  },
                ]}
              />
            </Card>
          </Spin>
        </>
      ) : null}

      <Modal
        title={tenantModal?.mode === 'edit' ? '编辑租户' : '创建租户'}
        open={Boolean(tenantModal)}
        confirmLoading={submitting}
        onOk={() => void submitTenant()}
        onCancel={() => setTenantModal(null)}
        okText={tenantModal?.mode === 'edit' ? '保存' : '创建'}
        cancelText="取消"
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请输入租户名称' }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item
            name="slug"
            label="Slug"
            rules={tenantModal?.mode === 'create' ? [{ required: true, message: '请输入租户 slug' }] : []}
          >
            <Input maxLength={64} disabled={tenantModal?.mode === 'edit'} />
          </Form.Item>
          {tenantModal?.mode === 'edit' ? (
            <Form.Item name="status" label="状态" rules={[{ required: true }]}>
              <Select
                options={[
                  { value: 'active', label: '正常' },
                  { value: 'disabled', label: '禁用' },
                ]}
              />
            </Form.Item>
          ) : null}
          <Form.Item
            name="settings"
            label="设置（JSON 对象）"
            rules={[{ required: true, message: '请输入 JSON 对象' }]}
          >
            <Input.TextArea rows={5} placeholder='{"region":"cn"}' />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
