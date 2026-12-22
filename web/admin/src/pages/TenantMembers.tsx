import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { errorMessage } from '../api/client';
import {
  addMember, listMembers, listRoleBindings, removeMember, updateMember,
} from '../api/admin';
import type { Member, MembershipStatus, Role } from '../api/types';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

const statusLabel: Record<MembershipStatus, string> = {
  active: '正常',
  disabled: '已禁用',
  removed: '已移除',
};

const statusColor: Record<MembershipStatus, string> = {
  active: 'green',
  disabled: 'red',
  removed: 'default',
};

type AddForm = { identifier: string; role_ids: string[] };
type EditForm = { status: 'active' | 'disabled'; role_ids: string[] };

export function TenantMembers({ tenantId, roles }: { tenantId: string; roles: Role[] }) {
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [rows, setRows] = useState<Member[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [addOpen, setAddOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<Member | null>(null);
  const [editLoading, setEditLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [addForm] = Form.useForm<AddForm>();
  const [editForm] = Form.useForm<EditForm>();

  const load = useCallback(async () => {
    if (!tenantId) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const result = await listMembers(tenantId, { page, size });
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

  const openAdd = () => {
    addForm.setFieldsValue({ identifier: '', role_ids: [] });
    setAddOpen(true);
  };

  const submitAdd = async () => {
    const values = await addForm.validateFields();
    const identifier = values.identifier.trim();
    if (!identifier) {
      return;
    }
    setSubmitting(true);
    try {
      await addMember(tenantId, identifier.includes('@')
        ? { email: identifier, role_ids: values.role_ids }
        : { user_id: identifier, role_ids: values.role_ids });
      message.success('成员已添加');
      setAddOpen(false);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const openEdit = async (member: Member) => {
    setEditTarget(member);
    editForm.setFieldsValue({
      status: member.status === 'disabled' ? 'disabled' : 'active',
      role_ids: [],
    });
    setEditLoading(true);
    try {
      const bindings = await listRoleBindings(tenantId, {
        subjectId: member.user_id, page: 1, size: 100,
      });
      editForm.setFieldsValue({ role_ids: bindings.items.map((binding) => binding.role_id) });
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setEditLoading(false);
    }
  };

  const submitEdit = async () => {
    if (!editTarget) {
      return;
    }
    const values = await editForm.validateFields();
    setSubmitting(true);
    try {
      await updateMember(tenantId, editTarget.user_id, {
        status: values.status,
        role_ids: values.role_ids,
      });
      message.success('成员状态与角色已更新');
      setEditTarget(null);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRemove = async (member: Member) => {
    try {
      await removeMember(tenantId, member.user_id);
      message.success('成员已移除，角色绑定已清除');
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const columns: ColumnsType<Member> = [
    {
      title: '成员',
      key: 'user',
      render: (_, member) => (
        <Space direction="vertical" size={2}>
          <Text strong>{member.user.display_name || '—'}</Text>
          <Text type="secondary">{member.user.email}</Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (value: MembershipStatus) => <Tag color={statusColor[value]}>{statusLabel[value]}</Tag>,
    },
    {
      title: '主租户',
      dataIndex: 'is_home',
      key: 'is_home',
      width: 90,
      render: (value: boolean) => (value ? '是' : '否'),
    },
    {
      title: '加入时间',
      dataIndex: 'joined_at',
      key: 'joined_at',
      width: 180,
      render: (value: string | null) => formatDateTime(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, member) => (
        <Space>
          {member.status !== 'removed' ? (
            <Button type="link" size="small" onClick={() => void openEdit(member)}>
              状态/角色
            </Button>
          ) : null}
          {member.status !== 'removed' ? (
            <Popconfirm
              title="移除该成员？"
              description="将清除该成员在本租户的全部角色绑定，且不能继续访问该租户。"
              okButtonProps={{ danger: true }}
              onConfirm={() => void handleRemove(member)}
            >
              <Button type="link" size="small" danger>移除</Button>
            </Popconfirm>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <Space style={{ marginBottom: 16 }}>
        <Button type="primary" icon={<PlusOutlined />} onClick={openAdd}>
          添加成员
        </Button>
        <Button onClick={() => void load()}>刷新</Button>
      </Space>
      {error ? (
        <Alert type="error" showIcon message="成员列表加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 750 }}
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
        title="添加成员"
        open={addOpen}
        confirmLoading={submitting}
        onOk={() => void submitAdd()}
        onCancel={() => setAddOpen(false)}
        okText="添加"
        cancelText="取消"
      >
        <Form form={addForm} layout="vertical">
          <Form.Item
            name="identifier"
            label="用户 ID 或邮箱"
            rules={[{ required: true, message: '请输入用户 ID 或已注册邮箱' }]}
            extra="目标用户必须处于 active 状态。"
          >
            <Input placeholder="用户 UUID 或已注册邮箱" />
          </Form.Item>
          <Form.Item name="role_ids" label="初始角色">
            <Select mode="multiple" allowClear options={roleOptions} placeholder="可选" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="成员状态与角色"
        open={Boolean(editTarget)}
        confirmLoading={submitting}
        onOk={() => void submitEdit()}
        onCancel={() => setEditTarget(null)}
        okText="保存"
        cancelText="取消"
      >
        {editTarget ? (
          <Text type="secondary">
            {editTarget.user.display_name}（{editTarget.user.email}）
          </Text>
        ) : null}
        <Form form={editForm} layout="vertical" style={{ marginTop: 16 }}>
          <Form.Item name="status" label="成员状态" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'active', label: '正常' },
                { value: 'disabled', label: '禁用' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="role_ids"
            label="角色集合"
            extra="保存时将全量替换该成员在本租户的角色绑定；留空表示移除所有角色。"
          >
            <Select mode="multiple" allowClear loading={editLoading} options={roleOptions} placeholder="选择角色" />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
