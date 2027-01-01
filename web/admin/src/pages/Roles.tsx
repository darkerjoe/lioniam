import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert, Button, Form, Input, Modal, Popconfirm, Select, Space, Table, Tabs, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import {
  createRoleBinding, createTenantGrant, createTenantRole, deleteRoleBinding, deleteTenantGrant, deleteTenantRole,
  listPermissions, listRoleBindings, listTenantGrants, listTenantRoles, setTenantRolePermissions, updateTenantRole,
} from '../api/admin';
import type { Permission, ResourceGrant, Role, RoleBinding } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

type RoleCreateForm = { code: string; name: string; description: string; permission_ids: string[] };
type RoleInfoForm = { name: string; description: string };
type RolePermissionsForm = { permission_ids: string[] };
type BindingForm = { subject_id: string; role_id: string };
type GrantForm = { permission_key: string; resource_id: string; subject_id: string };

export function Roles() {
  const { me, selectedTenantId, hasPermission } = useAdmin();
  const canManageRoles = Boolean(me?.platform_admin) || hasPermission('iam.role.manage');
  const canManageGrants = Boolean(me?.platform_admin) || hasPermission('iam.grant.manage');
  const [activeTab, setActiveTab] = useState('roles');

  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [permissionsLoading, setPermissionsLoading] = useState(false);
  const [permissionsError, setPermissionsError] = useState('');

  const [roles, setRoles] = useState<Role[]>([]);
  const [rolesTotal, setRolesTotal] = useState(0);
  const [rolesPage, setRolesPage] = useState(1);
  const [rolesSize, setRolesSize] = useState(20);
  const [rolesLoading, setRolesLoading] = useState(false);
  const [rolesError, setRolesError] = useState('');

  const [bindings, setBindings] = useState<RoleBinding[]>([]);
  const [bindingsTotal, setBindingsTotal] = useState(0);
  const [bindingsPage, setBindingsPage] = useState(1);
  const [bindingsSize, setBindingsSize] = useState(20);
  const [bindingsLoading, setBindingsLoading] = useState(false);
  const [bindingsError, setBindingsError] = useState('');

  const [grants, setGrants] = useState<ResourceGrant[]>([]);
  const [grantsTotal, setGrantsTotal] = useState(0);
  const [grantsPage, setGrantsPage] = useState(1);
  const [grantsSize, setGrantsSize] = useState(20);
  const [grantsLoading, setGrantsLoading] = useState(false);
  const [grantsError, setGrantsError] = useState('');

  const [roleCreateOpen, setRoleCreateOpen] = useState(false);
  const [roleInfoTarget, setRoleInfoTarget] = useState<Role | null>(null);
  const [rolePermissionsTarget, setRolePermissionsTarget] = useState<Role | null>(null);
  const [bindingOpen, setBindingOpen] = useState(false);
  const [grantOpen, setGrantOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [roleCreateForm] = Form.useForm<RoleCreateForm>();
  const [roleInfoForm] = Form.useForm<RoleInfoForm>();
  const [rolePermissionsForm] = Form.useForm<RolePermissionsForm>();
  const [bindingForm] = Form.useForm<BindingForm>();
  const [grantForm] = Form.useForm<GrantForm>();

  const permissionById = useMemo(() => new Map(permissions.map((permission) => [permission.id, permission])), [permissions]);
  const permissionByKey = useMemo(() => new Map(permissions.map((permission) => [permission.permission_key, permission])), [permissions]);
  const roleById = useMemo(() => new Map(roles.map((role) => [role.id, role])), [roles]);

  useEffect(() => {
    setRolesPage(1);
    setBindingsPage(1);
    setGrantsPage(1);
  }, [selectedTenantId]);

  const loadPermissions = useCallback(async () => {
    if (!selectedTenantId || (!canManageRoles && !canManageGrants)) {
      return;
    }
    setPermissionsLoading(true);
    setPermissionsError('');
    try {
      setPermissions(await listPermissions({ tenantId: selectedTenantId }));
    } catch (cause) {
      setPermissions([]);
      setPermissionsError(errorMessage(cause));
    } finally {
      setPermissionsLoading(false);
    }
  }, [canManageGrants, canManageRoles, selectedTenantId]);

  const loadRoles = useCallback(async () => {
    if (!selectedTenantId || !canManageRoles) {
      return;
    }
    setRolesLoading(true);
    setRolesError('');
    try {
      const result = await listTenantRoles(selectedTenantId, { page: rolesPage, size: rolesSize });
      setRoles(result.items);
      setRolesTotal(result.meta.total);
    } catch (cause) {
      setRolesError(errorMessage(cause));
    } finally {
      setRolesLoading(false);
    }
  }, [canManageRoles, rolesPage, rolesSize, selectedTenantId]);

  const loadBindings = useCallback(async () => {
    if (!selectedTenantId || !canManageRoles) {
      return;
    }
    setBindingsLoading(true);
    setBindingsError('');
    try {
      const result = await listRoleBindings(selectedTenantId, { page: bindingsPage, size: bindingsSize });
      setBindings(result.items);
      setBindingsTotal(result.meta.total);
    } catch (cause) {
      setBindingsError(errorMessage(cause));
    } finally {
      setBindingsLoading(false);
    }
  }, [bindingsPage, bindingsSize, canManageRoles, selectedTenantId]);

  const loadGrants = useCallback(async () => {
    if (!selectedTenantId || !canManageGrants) {
      return;
    }
    setGrantsLoading(true);
    setGrantsError('');
    try {
      const result = await listTenantGrants(selectedTenantId, { page: grantsPage, size: grantsSize });
      setGrants(result.items);
      setGrantsTotal(result.meta.total);
    } catch (cause) {
      setGrantsError(errorMessage(cause));
    } finally {
      setGrantsLoading(false);
    }
  }, [canManageGrants, grantsPage, grantsSize, selectedTenantId]);

  useEffect(() => {
    void loadPermissions();
  }, [loadPermissions]);

  useEffect(() => {
    void loadRoles();
  }, [loadRoles]);

  useEffect(() => {
    void loadBindings();
  }, [loadBindings]);

  useEffect(() => {
    void loadGrants();
  }, [loadGrants]);

  const permissionOptions = permissions.map((permission) => ({
    value: permission.id,
    label: permission.permission_key,
  }));

  const openRoleCreate = () => {
    roleCreateForm.setFieldsValue({ code: '', name: '', description: '', permission_ids: [] });
    setRoleCreateOpen(true);
  };

  const submitRoleCreate = async () => {
    if (!selectedTenantId) {
      return;
    }
    const values = await roleCreateForm.validateFields();
    setSubmitting(true);
    try {
      await createTenantRole(selectedTenantId, {
        code: values.code.trim(),
        name: values.name.trim(),
        description: values.description?.trim() || undefined,
        permission_ids: values.permission_ids,
      });
      message.success('角色已创建');
      setRoleCreateOpen(false);
      await loadRoles();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const openRoleInfo = (role: Role) => {
    roleInfoForm.setFieldsValue({ name: role.name, description: role.description });
    setRoleInfoTarget(role);
  };

  const submitRoleInfo = async () => {
    if (!selectedTenantId || !roleInfoTarget) {
      return;
    }
    const values = await roleInfoForm.validateFields();
    setSubmitting(true);
    try {
      await updateTenantRole(selectedTenantId, roleInfoTarget.id, {
        name: values.name.trim(), description: values.description?.trim() || '',
      });
      message.success('角色信息已更新');
      setRoleInfoTarget(null);
      await loadRoles();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const openRolePermissions = (role: Role) => {
    rolePermissionsForm.setFieldsValue({ permission_ids: role.permission_ids });
    setRolePermissionsTarget(role);
  };

  const submitRolePermissions = async () => {
    if (!selectedTenantId || !rolePermissionsTarget) {
      return;
    }
    const values = await rolePermissionsForm.validateFields();
    setSubmitting(true);
    try {
      await setTenantRolePermissions(selectedTenantId, rolePermissionsTarget.id, values.permission_ids);
      message.success('角色权限已更新');
      setRolePermissionsTarget(null);
      await loadRoles();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteRole = async (role: Role) => {
    if (!selectedTenantId) {
      return;
    }
    try {
      await deleteTenantRole(selectedTenantId, role.id);
      message.success('角色已删除');
      await loadRoles();
      await loadBindings();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const submitBinding = async () => {
    if (!selectedTenantId) {
      return;
    }
    const values = await bindingForm.validateFields();
    setSubmitting(true);
    try {
      await createRoleBinding(selectedTenantId, {
        subject_id: values.subject_id.trim(), role_id: values.role_id,
      });
      message.success('角色绑定已创建');
      setBindingOpen(false);
      await loadBindings();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteBinding = async (binding: RoleBinding) => {
    if (!selectedTenantId) {
      return;
    }
    try {
      await deleteRoleBinding(selectedTenantId, binding.id);
      message.success('角色绑定已解除');
      await loadBindings();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  const submitGrant = async () => {
    if (!selectedTenantId) {
      return;
    }
    const values = await grantForm.validateFields();
    const permission = permissionByKey.get(values.permission_key);
    if (!permission) {
      message.error('权限目录条目不存在');
      return;
    }
    setSubmitting(true);
    try {
      await createTenantGrant(selectedTenantId, {
        permission_key: permission.permission_key,
        resource_type: permission.resource_type,
        resource_id: values.resource_id.trim(),
        subject_id: values.subject_id.trim(),
      });
      message.success('资源 ACL 已创建');
      setGrantOpen(false);
      await loadGrants();
    } catch (cause) {
      message.error(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteGrant = async (grant: ResourceGrant) => {
    if (!selectedTenantId) {
      return;
    }
    try {
      await deleteTenantGrant(selectedTenantId, grant.id);
      message.success('资源 ACL 已撤销');
      await loadGrants();
    } catch (cause) {
      message.error(errorMessage(cause));
    }
  };

  if (!selectedTenantId) {
    return (
      <>
        <LionPageHeader title="角色与授权" subtitle="角色、绑定与资源 ACL" />
        <Alert type="warning" showIcon message="请先选择租户" description="角色与授权管理需要租户上下文。" />
      </>
    );
  }

  if (!canManageRoles && !canManageGrants) {
    return (
      <>
        <LionPageHeader title="角色与授权" subtitle="角色、绑定与资源 ACL" />
        <Alert type="warning" showIcon message="无权限访问" description="需要 iam.role.manage 或 iam.grant.manage。" />
      </>
    );
  }

  const roleColumns: ColumnsType<Role> = [
    {
      title: '角色',
      key: 'role',
      render: (_, role) => (
        <Space direction="vertical" size={2}>
          <Space>
            <Text strong>{role.name}</Text>
            {role.is_system ? <Tag>系统角色</Tag> : null}
          </Space>
          <Text type="secondary">{role.code}</Text>
        </Space>
      ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
    },
    {
      title: '权限',
      dataIndex: 'permission_ids',
      key: 'permission_ids',
      width: 320,
      render: (value: string[]) => (
        value.length > 0 ? (
          <Space wrap>
            {value.slice(0, 4).map((id) => <Tag key={id}>{permissionById.get(id)?.permission_key ?? id}</Tag>)}
            {value.length > 4 ? <Tag>+{value.length - 4}</Tag> : null}
          </Space>
        ) : <Text type="secondary">无</Text>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 190,
      render: (_, role) => (
        role.is_system ? <Text type="secondary">系统角色不可修改</Text> : (
          <Space>
            <Button type="link" size="small" onClick={() => openRoleInfo(role)}>信息</Button>
            <Button type="link" size="small" onClick={() => openRolePermissions(role)}>权限</Button>
            <Popconfirm
              title="删除该角色？"
              description="角色下的绑定将一并失效；请确认没有成员/邀请依赖该角色。"
              okButtonProps={{ danger: true }}
              onConfirm={() => void handleDeleteRole(role)}
            >
              <Button type="link" size="small" danger>删除</Button>
            </Popconfirm>
          </Space>
        )
      ),
    },
  ];

  const bindingColumns: ColumnsType<RoleBinding> = [
    {
      title: '用户',
      dataIndex: 'subject_id',
      key: 'subject_id',
      render: (value: string) => <Text copyable>{value}</Text>,
    },
    {
      title: '角色',
      dataIndex: 'role_id',
      key: 'role_id',
      render: (value: string) => {
        const role = roleById.get(value);
        return role ? `${role.name} (${role.code})` : value;
      },
    },
    {
      title: '授予人',
      dataIndex: 'granted_by_user_id',
      key: 'granted_by_user_id',
      render: (value: string | null) => value || '—',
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
      render: (_, binding) => (
        <Popconfirm
          title="解除该绑定？"
          description="解除后该用户将失去该角色对应的权限。"
          okButtonProps={{ danger: true }}
          onConfirm={() => void handleDeleteBinding(binding)}
        >
          <Button type="link" size="small" danger>解除</Button>
        </Popconfirm>
      ),
    },
  ];

  const grantColumns: ColumnsType<ResourceGrant> = [
    {
      title: '资源',
      key: 'resource',
      render: (_, grant) => (
        <Space direction="vertical" size={2}>
          <Text>{grant.resource_type}</Text>
          <Text type="secondary">{grant.resource_id}</Text>
        </Space>
      ),
    },
    {
      title: '权限键',
      dataIndex: 'permission_key',
      key: 'permission_key',
      render: (value: string) => <Text code>{value}</Text>,
    },
    {
      title: '主体',
      dataIndex: 'subject_id',
      key: 'subject_id',
      width: 250,
      render: (value: string) => <Text copyable>{value}</Text>,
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
      render: (_, grant) => (
        <Popconfirm
          title="撤销该资源 ACL？"
          description="撤销后该用户对该资源的直接授权立即失效。"
          okButtonProps={{ danger: true }}
          onConfirm={() => void handleDeleteGrant(grant)}
        >
          <Button type="link" size="small" danger>撤销</Button>
        </Popconfirm>
      ),
    },
  ];

  const tabs = [
    ...(canManageRoles ? [
      {
        key: 'roles',
        label: '角色',
        children: (
          <>
            <Space style={{ marginBottom: 16 }}>
              <Button type="primary" icon={<PlusOutlined />} onClick={openRoleCreate}>创建角色</Button>
              <Button onClick={() => void loadRoles()}>刷新</Button>
            </Space>
            {rolesError ? (
              <Alert type="error" showIcon message="角色加载失败" description={rolesError} style={{ marginBottom: 16 }} />
            ) : null}
            <Table
              rowKey="id"
              loading={rolesLoading}
              columns={roleColumns}
              dataSource={roles}
              scroll={{ x: 900 }}
              pagination={{
                current: rolesPage,
                pageSize: rolesSize,
                total: rolesTotal,
                showSizeChanger: true,
                showTotal: (value) => `共 ${value} 条`,
                onChange: (nextPage, nextSize) => {
                  setRolesPage(nextPage);
                  setRolesSize(nextSize);
                },
              }}
            />
          </>
        ),
      },
      {
        key: 'bindings',
        label: '绑定',
        children: (
          <>
            <Space style={{ marginBottom: 16 }}>
              <Button type="primary" icon={<PlusOutlined />} onClick={() => {
                bindingForm.setFieldsValue({ subject_id: '', role_id: '' });
                setBindingOpen(true);
              }}>
                创建绑定
              </Button>
              <Button onClick={() => void loadBindings()}>刷新</Button>
            </Space>
            {bindingsError ? (
              <Alert type="error" showIcon message="绑定加载失败" description={bindingsError} style={{ marginBottom: 16 }} />
            ) : null}
            <Table
              rowKey="id"
              loading={bindingsLoading}
              columns={bindingColumns}
              dataSource={bindings}
              scroll={{ x: 900 }}
              pagination={{
                current: bindingsPage,
                pageSize: bindingsSize,
                total: bindingsTotal,
                showSizeChanger: true,
                showTotal: (value) => `共 ${value} 条`,
                onChange: (nextPage, nextSize) => {
                  setBindingsPage(nextPage);
                  setBindingsSize(nextSize);
                },
              }}
            />
          </>
        ),
      },
    ] : []),
    ...(canManageGrants ? [
      {
        key: 'grants',
        label: '资源 ACL',
        children: (
          <>
            <Space style={{ marginBottom: 16 }}>
              <Button type="primary" icon={<PlusOutlined />} onClick={() => {
                grantForm.setFieldsValue({ permission_key: '', resource_id: '', subject_id: '' });
                setGrantOpen(true);
              }}>
                创建 ACL
              </Button>
              <Button onClick={() => void loadGrants()}>刷新</Button>
            </Space>
            {grantsError ? (
              <Alert type="error" showIcon message="资源 ACL 加载失败" description={grantsError} style={{ marginBottom: 16 }} />
            ) : null}
            <Table
              rowKey="id"
              loading={grantsLoading}
              columns={grantColumns}
              dataSource={grants}
              scroll={{ x: 950 }}
              pagination={{
                current: grantsPage,
                pageSize: grantsSize,
                total: grantsTotal,
                showSizeChanger: true,
                showTotal: (value) => `共 ${value} 条`,
                onChange: (nextPage, nextSize) => {
                  setGrantsPage(nextPage);
                  setGrantsSize(nextSize);
                },
              }}
            />
          </>
        ),
      },
    ] : []),
  ];
  const activeKey = tabs.some((tab) => tab.key === activeTab) ? activeTab : tabs[0]?.key;

  return (
    <>
      <LionPageHeader title="角色与授权" subtitle="角色、绑定与资源 ACL" />
      {permissionsError ? (
        <Alert
          type="warning"
          showIcon
          message="权限目录加载失败"
          description={permissionsError}
          style={{ marginBottom: 16 }}
        />
      ) : null}
      <Tabs activeKey={activeKey} onChange={setActiveTab} items={tabs} />

      <Modal
        title="创建角色"
        open={roleCreateOpen}
        confirmLoading={submitting}
        onOk={() => void submitRoleCreate()}
        onCancel={() => setRoleCreateOpen(false)}
        okText="创建"
        cancelText="取消"
        width={640}
      >
        <Form form={roleCreateForm} layout="vertical">
          <Form.Item
            name="code"
            label="角色 code"
            rules={[{ required: true, message: '请输入角色 code' }]}
            extra="例如 release_owner；创建后不可修改。"
          >
            <Input maxLength={64} />
          </Form.Item>
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请输入角色名称' }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={2} maxLength={500} />
          </Form.Item>
          <Form.Item name="permission_ids" label="权限">
            <Select
              mode="multiple"
              allowClear
              loading={permissionsLoading}
              options={permissionOptions}
              optionFilterProp="label"
              placeholder="选择权限目录条目"
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="编辑角色信息"
        open={Boolean(roleInfoTarget)}
        confirmLoading={submitting}
        onOk={() => void submitRoleInfo()}
        onCancel={() => setRoleInfoTarget(null)}
        okText="保存"
        cancelText="取消"
      >
        <Form form={roleInfoForm} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请输入角色名称' }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={3} maxLength={500} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={rolePermissionsTarget ? `设置角色权限 · ${rolePermissionsTarget.name}` : '设置角色权限'}
        open={Boolean(rolePermissionsTarget)}
        confirmLoading={submitting}
        onOk={() => void submitRolePermissions()}
        onCancel={() => setRolePermissionsTarget(null)}
        okText="保存"
        cancelText="取消"
        width={640}
      >
        <Form form={rolePermissionsForm} layout="vertical">
          <Form.Item
            name="permission_ids"
            label="权限集合"
            extra="保存时将全量替换该角色的权限集合。"
          >
            <Select
              mode="multiple"
              allowClear
              loading={permissionsLoading}
              options={permissionOptions}
              optionFilterProp="label"
              placeholder="选择权限"
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="创建角色绑定"
        open={bindingOpen}
        confirmLoading={submitting}
        onOk={() => void submitBinding()}
        onCancel={() => setBindingOpen(false)}
        okText="创建"
        cancelText="取消"
      >
        <Form form={bindingForm} layout="vertical">
          <Form.Item
            name="subject_id"
            label="用户 ID"
            rules={[{ required: true, message: '请输入用户 UUID' }]}
            extra="v1 绑定主体固定为 user。"
          >
            <Input placeholder="用户 UUID" />
          </Form.Item>
          <Form.Item name="role_id" label="角色" rules={[{ required: true, message: '请选择角色' }]}>
            <Select
              options={roles.map((role) => ({ value: role.id, label: `${role.name} (${role.code})` }))}
              placeholder="选择角色"
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="创建资源 ACL"
        open={grantOpen}
        confirmLoading={submitting}
        onOk={() => void submitGrant()}
        onCancel={() => setGrantOpen(false)}
        okText="创建"
        cancelText="取消"
        width={620}
      >
        <Form form={grantForm} layout="vertical">
          <Form.Item
            name="permission_key"
            label="权限键"
            rules={[{ required: true, message: '请选择权限键' }]}
            extra="资源类型由所选权限键自动带入。"
          >
            <Select
              showSearch
              optionFilterProp="label"
              loading={permissionsLoading}
              options={permissions.map((permission) => ({
                value: permission.permission_key,
                label: `${permission.permission_key} · ${permission.resource_type}`,
              }))}
              placeholder="选择权限"
            />
          </Form.Item>
          <Form.Item name="resource_id" label="资源 ID" rules={[{ required: true, message: '请输入资源 ID' }]}>
            <Input placeholder="业务资源 ID" />
          </Form.Item>
          <Form.Item name="subject_id" label="用户 ID" rules={[{ required: true, message: '请输入用户 UUID' }]}>
            <Input placeholder="用户 UUID" />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
