import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Modal, Popconfirm, Select, Space, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import { grantPlatformAdmin, listPlatformAdmins, listUsers, revokePlatformAdmin } from '../api/admin';
import type { AdminUser, PlatformAdmin } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

export function PlatformAdmins() {
  const { me } = useAdmin();
  const [admins, setAdmins] = useState<PlatformAdmin[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [grantOpen, setGrantOpen] = useState(false);
  const [grantUserId, setGrantUserId] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [adminList, userResult] = await Promise.all([
        listPlatformAdmins(),
        listUsers({ page: 1, size: 100, status: 'active' }),
      ]);
      setAdmins(adminList);
      setUsers(userResult.items);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const userOptions = useMemo(() => users.map((user) => ({
    value: user.id,
    label: `${user.display_name}（${user.email}）`,
  })), [users]);

  const openGrant = () => {
    setGrantUserId('');
    setGrantOpen(true);
  };

  const submitGrant = async () => {
    if (!grantUserId) {
      message.warning('请选择要授予的用户');
      return;
    }
    setSubmitting(true);
    try {
      await grantPlatformAdmin(grantUserId);
      message.success('平台管理员已授予');
      setGrantOpen(false);
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (admin: PlatformAdmin) => {
    try {
      await revokePlatformAdmin(admin.user_id);
      message.success('平台管理员已撤销');
      await load();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  if (!me?.platform_admin) {
    return (
      <>
        <LionPageHeader title="平台管理员" subtitle="平台管理员授予与撤销" />
        <Alert type="warning" showIcon message="无权限访问" description="平台管理员管理仅平台管理员可用。" />
      </>
    );
  }

  const columns: ColumnsType<PlatformAdmin> = [
    {
      title: '管理员',
      key: 'user',
      render: (_, admin) => (
        <Space direction="vertical" size={2}>
          <Text strong>{admin.display_name}</Text>
          <Text type="secondary">{admin.email}</Text>
          <Text type="secondary" copyable>{admin.user_id}</Text>
        </Space>
      ),
    },
    {
      title: '授予人',
      dataIndex: 'granted_by_user_id',
      key: 'granted_by_user_id',
      width: 240,
      render: (value: string | null) => value || <Tag>系统引导</Tag>,
    },
    {
      title: '授予时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      render: (_, admin) => (
        <Popconfirm
          title="撤销平台管理员？"
          description="撤销后该用户将失去跨租户平台管理权限；不能移除最后一个平台管理员。"
          okButtonProps={{ danger: true }}
          onConfirm={() => void handleRevoke(admin)}
        >
          <Button type="link" size="small" danger>撤销</Button>
        </Popconfirm>
      ),
    },
  ];

  return (
    <>
      <LionPageHeader title="平台管理员" subtitle="平台管理员授予与撤销" />
      <Alert
        type="info"
        showIcon
        message="平台管理员拥有跨租户管理权限"
        description="授予/撤销会递增所有租户的策略版本并写入审计；系统禁止移除最后一个平台管理员。"
        style={{ marginBottom: 16 }}
      />
      <Space style={{ marginBottom: 16 }}>
        <Button type="primary" icon={<PlusOutlined />} onClick={openGrant}>
          授予平台管理员
        </Button>
        <Button onClick={() => void load()}>刷新</Button>
      </Space>
      {error ? (
        <Alert type="error" showIcon message="平台管理员加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="user_id"
        loading={loading}
        columns={columns}
        dataSource={admins}
        pagination={false}
        scroll={{ x: 800 }}
      />
      <Modal
        title="授予平台管理员"
        open={grantOpen}
        confirmLoading={submitting}
        onOk={() => void submitGrant()}
        onCancel={() => setGrantOpen(false)}
        okText="授予"
        cancelText="取消"
      >
        <Text type="secondary">仅可授予 active 用户。列表展示前 100 个匹配用户。</Text>
        <Select
          style={{ width: '100%', marginTop: 12 }}
          showSearch
          optionFilterProp="label"
          value={grantUserId || undefined}
          options={userOptions}
          onChange={setGrantUserId}
          placeholder="选择用户"
        />
      </Modal>
    </>
  );
}
