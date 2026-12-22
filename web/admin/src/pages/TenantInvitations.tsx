import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { errorMessage } from '../api/client';
import { createInvitation, listInvitations, revokeInvitation } from '../api/admin';
import type { Invitation, InvitationStatus, Role } from '../api/types';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

const statusLabel: Record<InvitationStatus, string> = {
  pending: '待接受',
  accepted: '已接受',
  revoked: '已撤销',
  expired: '已过期',
};

const statusColor: Record<InvitationStatus, string> = {
  pending: 'gold',
  accepted: 'green',
  revoked: 'default',
  expired: 'default',
};

type InvitationForm = { email: string; role_ids: string[]; expires_in: number };

export function TenantInvitations({ tenantId, roles }: { tenantId: string; roles: Role[] }) {
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [rows, setRows] = useState<Invitation[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm<InvitationForm>();

  const load = useCallback(async () => {
    if (!tenantId) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const result = await listInvitations(tenantId, { page, size });
      setRows(result.items);
      setTotal(result.meta.total);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [page, size, tenantId]);

  useEffect(() => {
    setPage(1);
  }, [tenantId]);

  useEffect(() => {
    void load();
  }, [load]);

  const roleOptions = roles.map((role) => ({ value: role.id, label: `${role.name} (${role.code})` }));
  const roleNames = new Map(roles.map((role) => [role.id, role.name]));

  const openCreate = () => {
    form.setFieldsValue({ email: '', role_ids: [], expires_in: 604800 });
    setCreateOpen(true);
  };

  const submitCreate = async () => {
    const values = await form.validateFields();
    setSubmitting(true);
    try {
      await createInvitation(tenantId, {
        email: values.email.trim(),
        role_ids: values.role_ids,
        expires_in: values.expires_in,
      });
      message.success('邀请已创建，邀请邮件已进入发送队列');
      setCreateOpen(false);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (invitation: Invitation) => {
    try {
      await revokeInvitation(tenantId, invitation.id);
      message.success('邀请已撤销');
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const columns: ColumnsType<Invitation> = [
    {
      title: '邀请邮箱',
      dataIndex: 'email',
      key: 'email',
      render: (value: string) => <Text strong>{value}</Text>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (value: InvitationStatus) => <Tag color={statusColor[value]}>{statusLabel[value]}</Tag>,
    },
    {
      title: '目标角色',
      dataIndex: 'role_ids',
      key: 'role_ids',
      render: (value: string[]) => (
        value.length > 0
          ? <Space wrap>{value.map((roleId) => <Tag key={roleId}>{roleNames.get(roleId) ?? roleId}</Tag>)}</Space>
          : <Text type="secondary">默认成员角色</Text>
      ),
    },
    {
      title: '过期时间',
      dataIndex: 'expires_at',
      key: 'expires_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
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
      width: 90,
      render: (_, invitation) => (
        invitation.status === 'pending' ? (
          <Popconfirm
            title="撤销该邀请？"
            description="撤销后邀请链接将无法使用。"
            okButtonProps={{ danger: true }}
            onConfirm={() => void handleRevoke(invitation)}
          >
            <Button type="link" size="small" danger>撤销</Button>
          </Popconfirm>
        ) : (
          <Text type="secondary">—</Text>
        )
      ),
    },
  ];

  return (
    <>
      <Space style={{ marginBottom: 16 }}>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          创建邀请
        </Button>
        <Button onClick={() => void load()}>刷新</Button>
      </Space>
      <Alert
        type="info"
        showIcon
        message="邀请响应不返回明文令牌"
        description="邀请链接仅通过邮件发送；列表只显示元数据。已注册用户应通过成员管理添加。"
        style={{ marginBottom: 16 }}
      />
      {error ? (
        <Alert type="error" showIcon message="邀请列表加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 900 }}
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
        title="创建邀请"
        open={createOpen}
        confirmLoading={submitting}
        onOk={() => void submitCreate()}
        onCancel={() => setCreateOpen(false)}
        okText="发送邀请"
        cancelText="取消"
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="email"
            label="邀请邮箱"
            rules={[
              { required: true, message: '请输入邀请邮箱' },
              { type: 'email', message: '邮箱格式不正确' },
            ]}
            extra="邀请仅适用于尚未注册的邮箱。"
          >
            <Input placeholder="name@example.com" />
          </Form.Item>
          <Form.Item name="role_ids" label="目标角色">
            <Select mode="multiple" allowClear options={roleOptions} placeholder="可选：接受邀请时自动绑定" />
          </Form.Item>
          <Form.Item
            name="expires_in"
            label="有效期（秒）"
            rules={[{ required: true, message: '请输入有效期' }]}
          >
            <InputNumber min={60} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
