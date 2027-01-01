import { useCallback, useEffect, useState } from 'react';
import {
  Alert, Button, Descriptions, Drawer, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import { deleteUser, disableUser, enableUser, listUsers, updateUserProfile } from '../api/admin';
import type { AdminUser, UserStatus } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

const statusOptions = [
  { value: '', label: '全部状态' },
  { value: 'pending', label: '待激活' },
  { value: 'active', label: '正常' },
  { value: 'disabled', label: '已禁用' },
  { value: 'pending_deletion', label: '待注销' },
  { value: 'deleted', label: '已注销' },
];

const statusColor: Record<UserStatus, string> = {
  pending: 'gold',
  active: 'green',
  disabled: 'red',
  pending_deletion: 'orange',
  deleted: 'default',
};

const statusLabel: Record<UserStatus, string> = {
  pending: '待激活',
  active: '正常',
  disabled: '已禁用',
  pending_deletion: '待注销',
  deleted: '已注销',
};

type ProfileForm = {
  display_name: string;
  locale: string;
  timezone: string;
  profile_claims: string;
};

export function Users() {
  const { me } = useAdmin();
  const [query, setQuery] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [rows, setRows] = useState<AdminUser[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<AdminUser | null>(null);
  const [profileOpen, setProfileOpen] = useState(false);
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileForm] = Form.useForm<ProfileForm>();

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const result = await listUsers({ query: appliedQuery, status, page, size });
      setRows(result.items);
      setTotal(result.meta.total);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [appliedQuery, page, size, status]);

  useEffect(() => {
    void load();
  }, [load]);

  const refresh = async () => {
    await load();
  };

  const handleStatus = async (user: AdminUser, action: 'enable' | 'disable' | 'delete') => {
    try {
      if (action === 'enable') {
        await enableUser(user.id);
        message.success('用户已启用');
      } else if (action === 'disable') {
        await disableUser(user.id);
        message.success('用户已禁用，会话与刷新令牌已撤销');
      } else {
        await deleteUser(user.id);
        message.success('已发起注销，用户进入待注销状态');
      }
      await refresh();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const openProfile = (user: AdminUser) => {
    profileForm.setFieldsValue({
      display_name: user.display_name,
      locale: user.locale ?? '',
      timezone: user.timezone ?? '',
      profile_claims: JSON.stringify(user.profile_claims ?? {}, null, 2),
    });
    setProfileOpen(true);
  };

  const submitProfile = async () => {
    if (!selected) {
      return;
    }
    const values = await profileForm.validateFields();
    let profileClaims: Record<string, string>;
    try {
      const parsed: unknown = JSON.parse(values.profile_claims || '{}');
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('profile_claims must be an object');
      }
      profileClaims = parsed as Record<string, string>;
    } catch {
      profileForm.setFields([{ name: 'profile_claims', errors: ['profile_claims 必须是 JSON 对象'] }]);
      return;
    }
    setProfileSaving(true);
    try {
      const updated = await updateUserProfile(selected.id, {
        display_name: values.display_name,
        locale: values.locale ?? '',
        timezone: values.timezone ?? '',
        profile_claims: profileClaims,
      });
      message.success('用户资料已更新');
      setProfileOpen(false);
      setSelected(updated);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setProfileSaving(false);
    }
  };

  if (!me?.platform_admin) {
    return (
      <>
        <LionPageHeader title="用户" subtitle="用户查询、状态与生命周期管理" />
        <Alert type="warning" showIcon message="无权限访问" description="用户管理仅平台管理员可用。" />
      </>
    );
  }

  const columns: ColumnsType<AdminUser> = [
    {
      title: '用户',
      dataIndex: 'display_name',
      key: 'display_name',
      render: (_, user) => (
        <Space direction="vertical" size={2}>
          <Text strong>{user.display_name}</Text>
          <Text type="secondary">{user.email}</Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 110,
      render: (value: UserStatus) => <Tag color={statusColor[value]}>{statusLabel[value]}</Tag>,
    },
    {
      title: '邮箱验证',
      dataIndex: 'email_verified',
      key: 'email_verified',
      width: 110,
      render: (value: boolean) => (value ? '已验证' : '未验证'),
    },
    {
      title: '最近登录',
      dataIndex: 'last_login_at',
      key: 'last_login_at',
      width: 180,
      render: (value: string | null) => formatDateTime(value),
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
      width: 230,
      render: (_, user) => (
        <Space size={4} wrap>
          <Button type="link" size="small" onClick={() => setSelected(user)}>
            详情
          </Button>
          {user.status === 'disabled' ? (
            <Popconfirm
              title="启用该用户？"
              description="启用后用户可重新登录并访问其已有授权。"
              onConfirm={() => void handleStatus(user, 'enable')}
            >
              <Button type="link" size="small">启用</Button>
            </Popconfirm>
          ) : null}
          {user.status === 'active' || user.status === 'pending' ? (
            <Popconfirm
              title="禁用该用户？"
              description="该用户现有会话与刷新令牌将立即撤销。"
              okButtonProps={{ danger: true }}
              onConfirm={() => void handleStatus(user, 'disable')}
            >
              <Button type="link" size="small" danger>禁用</Button>
            </Popconfirm>
          ) : null}
          {user.status === 'active' || user.status === 'disabled' ? (
            <Popconfirm
              title="发起用户注销？"
              description="用户将进入待注销状态，现有会话与刷新令牌将立即撤销。"
              okButtonProps={{ danger: true }}
              onConfirm={() => void handleStatus(user, 'delete')}
            >
              <Button type="link" size="small" danger>注销</Button>
            </Popconfirm>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="用户" subtitle="用户查询、状态与生命周期管理" />
      <Alert
        type="info"
        showIcon
        message="用户状态影响访问令牌"
        description="禁用或注销用户后，其既有访问令牌在校验中失效；启用后可恢复登录。"
        style={{ marginBottom: 16 }}
      />
      <Space wrap style={{ marginBottom: 16 }}>
        <Input
          placeholder="按邮箱或显示名搜索"
          allowClear
          style={{ width: 260 }}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onPressEnter={() => {
            setAppliedQuery(query);
            setPage(1);
          }}
        />
        <Select
          style={{ width: 140 }}
          value={status}
          options={statusOptions}
          onChange={(value) => {
            setStatus(value);
            setPage(1);
          }}
          aria-label="用户状态筛选"
        />
        <Button
          type="primary"
          onClick={() => {
            setAppliedQuery(query);
            setPage(1);
          }}
        >
          查询
        </Button>
        <Button
          icon={<ReloadOutlined />}
          onClick={() => {
            setQuery('');
            setAppliedQuery('');
            setStatus('');
            setPage(1);
          }}
        >
          重置
        </Button>
      </Space>
      {error ? (
        <Alert type="error" showIcon message="用户列表加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 1050 }}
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
      <Drawer
        title="用户详情"
        width={520}
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
      >
        {selected ? (
          <Space direction="vertical" style={{ width: '100%' }}>
            <Button type="primary" onClick={() => openProfile(selected)}>编辑用户资料</Button>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="用户 ID">
              <Text copyable>{selected.id}</Text>
            </Descriptions.Item>
              <Descriptions.Item label="显示名">{selected.display_name}</Descriptions.Item>
              <Descriptions.Item label="邮箱">{selected.email}</Descriptions.Item>
              <Descriptions.Item label="Locale">{selected.locale || '—'}</Descriptions.Item>
              <Descriptions.Item label="Timezone">{selected.timezone || '—'}</Descriptions.Item>
              <Descriptions.Item label="Profile Claims">
                <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                  {JSON.stringify(selected.profile_claims ?? {}, null, 2)}
                </pre>
              </Descriptions.Item>
              <Descriptions.Item label="状态">
                <Tag color={statusColor[selected.status]}>{statusLabel[selected.status]}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="邮箱已验证">{selected.email_verified ? '是' : '否'}</Descriptions.Item>
              <Descriptions.Item label="最近登录">{formatDateTime(selected.last_login_at)}</Descriptions.Item>
              <Descriptions.Item label="创建时间">{formatDateTime(selected.created_at)}</Descriptions.Item>
              <Descriptions.Item label="更新时间">{formatDateTime(selected.updated_at)}</Descriptions.Item>
              <Descriptions.Item label="禁用时间">{formatDateTime(selected.disabled_at)}</Descriptions.Item>
              <Descriptions.Item label="注销时间">{formatDateTime(selected.deleted_at)}</Descriptions.Item>
            </Descriptions>
          </Space>
        ) : null}
      </Drawer>
      <Modal
        title="编辑用户资料"
        open={profileOpen}
        onCancel={() => setProfileOpen(false)}
        onOk={() => void submitProfile()}
        confirmLoading={profileSaving}
        destroyOnClose
      >
        <Form form={profileForm} layout="vertical">
          <Form.Item name="display_name" label="显示名" rules={[{ required: true, message: '请输入显示名' }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item name="locale" label="Locale" extra="BCP 47，例如 en-US；可留空">
            <Input maxLength={35} />
          </Form.Item>
          <Form.Item name="timezone" label="Timezone" extra="IANA，例如 UTC 或 Asia/Shanghai；可留空">
            <Input maxLength={64} />
          </Form.Item>
          <Form.Item
            name="profile_claims"
            label="Profile Claims（JSON 对象）"
            extra="仅支持 given_name、family_name、middle_name、nickname、preferred_username、profile、picture、website、gender、birthdate；值必须为字符串。"
          >
            <Input.TextArea rows={8} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
