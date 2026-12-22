import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Form, Input, Modal, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { LionPageHeader } from '@dmt/lionui-react';
import { errorMessage } from '../api/client';
import {
  approveRegistration, listRegistrationRequests, listTenantRoles, rejectRegistration,
} from '../api/admin';
import type { RegistrationRequest, RegistrationStatus, Role } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

const statusOptions = [
  { value: '', label: '全部状态' },
  { value: 'pending_review', label: '待审核' },
  { value: 'approved_pending_activation', label: '待激活' },
  { value: 'completed', label: '已完成' },
  { value: 'rejected', label: '已拒绝' },
  { value: 'pending_email_verification', label: '待邮箱验证' },
  { value: 'cancelled', label: '已取消' },
  { value: 'expired', label: '已过期' },
];

const statusColor: Record<RegistrationStatus, string> = {
  pending_email_verification: 'default',
  pending_review: 'gold',
  approved_pending_activation: 'blue',
  completed: 'green',
  rejected: 'red',
  cancelled: 'default',
  expired: 'default',
};

const statusLabel: Record<RegistrationStatus, string> = {
  pending_email_verification: '待邮箱验证',
  pending_review: '待审核',
  approved_pending_activation: '待激活',
  completed: '已完成',
  rejected: '已拒绝',
  cancelled: '已取消',
  expired: '已过期',
};

type ApproveForm = { tenant_id: string; role_ids: string[]; note: string };

export function RegistrationRequests() {
  const { me, selectedTenantId } = useAdmin();
  const [status, setStatus] = useState('pending_review');
  const [tenantFilter, setTenantFilter] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [rows, setRows] = useState<RegistrationRequest[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [approveTarget, setApproveTarget] = useState<RegistrationRequest | null>(null);
  const [rejectTarget, setRejectTarget] = useState<RegistrationRequest | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [roleLoading, setRoleLoading] = useState(false);
  const [roles, setRoles] = useState<Role[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm<ApproveForm>();

  const isPlatform = Boolean(me?.platform_admin);

  useEffect(() => {
    if (!isPlatform && selectedTenantId) {
      setTenantFilter(selectedTenantId);
    }
  }, [isPlatform, selectedTenantId]);

  const effectiveTenant = isPlatform ? tenantFilter : (tenantFilter || selectedTenantId);
  const tenantName = useMemo(() => {
    const map = new Map((me?.tenants ?? []).map((tenant) => [tenant.tenant_id, tenant.name]));
    return (tenantId: string | null) => (tenantId ? map.get(tenantId) ?? tenantId : '平台级');
  }, [me]);

  const load = useCallback(async () => {
    if (!isPlatform && !effectiveTenant) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const result = await listRegistrationRequests({
        status, tenantId: effectiveTenant || undefined, page, size,
      });
      setRows(result.items);
      setTotal(result.meta.total);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [effectiveTenant, isPlatform, page, size, status]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadRoles = async (tenantId: string) => {
    if (!tenantId) {
      setRoles([]);
      return;
    }
    setRoleLoading(true);
    try {
      const result = await listTenantRoles(tenantId, { page: 1, size: 100 });
      setRoles(result.items);
    } catch (cause) {
      setRoles([]);
      message.error(errorMessage(cause));
    } finally {
      setRoleLoading(false);
    }
  };

  const openApprove = (request: RegistrationRequest) => {
    const tenantId = request.requested_tenant_id || selectedTenantId || '';
    setApproveTarget(request);
    form.setFieldsValue({ tenant_id: tenantId, role_ids: [], note: '' });
    void loadRoles(tenantId);
  };

  const submitApprove = async () => {
    if (!approveTarget) {
      return;
    }
    const values = await form.validateFields();
    setSubmitting(true);
    try {
      await approveRegistration(approveTarget.id, {
        tenant_id: values.tenant_id || undefined,
        role_ids: values.role_ids?.length ? values.role_ids : undefined,
        note: values.note || undefined,
      });
      message.success('注册申请已通过，激活邮件已发送');
      setApproveTarget(null);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const submitReject = async () => {
    if (!rejectTarget) {
      return;
    }
    if (!rejectReason.trim()) {
      message.warning('请填写拒绝原因');
      return;
    }
    setSubmitting(true);
    try {
      await rejectRegistration(rejectTarget.id, rejectReason.trim());
      message.success('注册申请已拒绝');
      setRejectTarget(null);
      setRejectReason('');
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const columns: ColumnsType<RegistrationRequest> = [
    {
      title: '申请人',
      dataIndex: 'email',
      key: 'email',
      render: (_, request) => (
        <Space direction="vertical" size={2}>
          <Text strong>{request.display_name}</Text>
          <Text type="secondary">{request.email}</Text>
        </Space>
      ),
    },
    {
      title: '目标租户',
      dataIndex: 'requested_tenant_id',
      key: 'tenant',
      width: 160,
      render: (value: string | null) => tenantName(value),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (value: RegistrationStatus) => <Tag color={statusColor[value]}>{statusLabel[value]}</Tag>,
    },
    {
      title: '提交时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '审核信息',
      key: 'review',
      width: 200,
      render: (_, request) => (
        <Space direction="vertical" size={2}>
          <Text type="secondary">审核人：{request.reviewed_by_user_id || '—'}</Text>
          <Text type="secondary">时间：{formatDateTime(request.reviewed_at)}</Text>
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 160,
      render: (_, request) => (
        request.status === 'pending_review' ? (
          <Space>
            <Button type="link" size="small" onClick={() => openApprove(request)}>通过</Button>
            <Button type="link" size="small" danger onClick={() => {
              setRejectTarget(request);
              setRejectReason('');
            }}>拒绝</Button>
          </Space>
        ) : (
          <Text type="secondary">—</Text>
        )
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="注册审核" subtitle="注册申请审核、成员与角色分配" />
      {!isPlatform && !effectiveTenant ? (
        <Alert type="warning" showIcon message="请先选择租户" description="租户管理员审核需要指定本租户。" />
      ) : null}
      <Space wrap style={{ marginBottom: 16 }}>
        <Select
          style={{ width: 160 }}
          value={status}
          options={statusOptions}
          onChange={(value) => {
            setStatus(value);
            setPage(1);
          }}
          aria-label="注册申请状态筛选"
        />
        <Select
          style={{ width: 200 }}
          value={effectiveTenant}
          aria-label="租户筛选"
          options={[
            ...(isPlatform ? [{ value: '', label: '全部租户' }] : []),
            ...(me?.tenants ?? []).map((tenant) => ({ value: tenant.tenant_id, label: tenant.name })),
          ]}
          onChange={(value) => {
            setTenantFilter(value);
            setPage(1);
          }}
        />
        <Button onClick={() => void load()}>刷新</Button>
      </Space>
      {error ? (
        <Alert type="error" showIcon message="注册申请加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 1000 }}
        pagination={{
          current: page,
          pageSize: size,
          total,
          showSizeChanger: true,
          showTotal: (value) => `共 ${value} 条`,
          onChange: (nextPage, nextSize) => {
            setPage(nextPage);
            setSize(nextSize);
          },
        }}
      />

      <Modal
        title="通过注册申请"
        open={Boolean(approveTarget)}
        confirmLoading={submitting}
        onOk={() => void submitApprove()}
        onCancel={() => setApproveTarget(null)}
        okText="通过并发送激活"
        cancelText="取消"
      >
        {approveTarget ? (
          <Alert
            type="info"
            showIcon
            message={`${approveTarget.display_name}（${approveTarget.email}）`}
            description="通过后将创建用户并发送激活邮件；响应不会返回激活令牌。"
            style={{ marginBottom: 16 }}
          />
        ) : null}
        <Form form={form} layout="vertical">
          <Form.Item name="tenant_id" label="目标租户">
            <Select
              disabled={!isPlatform}
              options={(me?.tenants ?? []).map((tenant) => ({ value: tenant.tenant_id, label: tenant.name }))}
              onChange={(value: string) => void loadRoles(value)}
              placeholder="选择租户"
            />
          </Form.Item>
          <Form.Item name="role_ids" label="初始角色">
            <Select
              mode="multiple"
              allowClear
              loading={roleLoading}
              placeholder="可选：选择租户角色"
              options={roles.map((role) => ({ value: role.id, label: `${role.name} (${role.code})` }))}
            />
          </Form.Item>
          <Form.Item name="note" label="审核备注">
            <Input.TextArea rows={3} maxLength={500} showCount placeholder="可选" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="拒绝注册申请"
        open={Boolean(rejectTarget)}
        confirmLoading={submitting}
        onOk={() => void submitReject()}
        onCancel={() => setRejectTarget(null)}
        okText="拒绝"
        okButtonProps={{ danger: true }}
        cancelText="取消"
      >
        {rejectTarget ? (
          <Text type="secondary">{rejectTarget.display_name}（{rejectTarget.email}）</Text>
        ) : null}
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
