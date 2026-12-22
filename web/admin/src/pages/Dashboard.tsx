import { useEffect, useState } from 'react';
import { Alert, Card, Col, Descriptions, Row, Spin, Tag, Typography } from 'antd';
import {
  AppstoreOutlined,
  BankOutlined,
  SafetyCertificateOutlined,
  SolutionOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { LionPageHeader, LionStatCard } from '@dmt/lionui-react';
import { errorMessage } from '../api/client';
import {
  listApplications,
  listInvitations,
  listMembers,
  listRegistrationRequests,
  listTenants,
  listTenantRoles,
  listUsers,
} from '../api/admin';
import { useAdmin } from '../auth/AdminContext';

const { Paragraph, Text } = Typography;

type Counts = {
  users?: number;
  tenants?: number;
  applications?: number;
  registrations?: number;
  members?: number;
  invitations?: number;
  roles?: number;
};

export function Dashboard() {
  const { me, selectedTenantId, selectedTenant } = useAdmin();
  const [counts, setCounts] = useState<Counts>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!me) {
      return;
    }
    let active = true;
    async function load() {
      setLoading(true);
      setError('');
      try {
        if (me?.platform_admin) {
          const [users, tenants, applications, registrations] = await Promise.all([
            listUsers({ page: 1, size: 1 }),
            listTenants({ page: 1, size: 1 }),
            listApplications({ page: 1, size: 1 }),
            listRegistrationRequests({ status: 'pending_review', page: 1, size: 1 }),
          ]);
          if (active) {
            setCounts({
              users: users.meta.total,
              tenants: tenants.meta.total,
              applications: applications.meta.total,
              registrations: registrations.meta.total,
            });
          }
        } else if (selectedTenantId) {
          const [members, invitations, roles, registrations] = await Promise.all([
            listMembers(selectedTenantId, { page: 1, size: 1 }),
            listInvitations(selectedTenantId, { status: 'pending', page: 1, size: 1 }),
            listTenantRoles(selectedTenantId, { page: 1, size: 1 }),
            listRegistrationRequests({
              status: 'pending_review', tenantId: selectedTenantId, page: 1, size: 1,
            }),
          ]);
          if (active) {
            setCounts({
              members: members.meta.total,
              invitations: invitations.meta.total,
              roles: roles.meta.total,
              registrations: registrations.meta.total,
            });
          }
        }
      } catch (cause) {
        if (active) {
          setError(errorMessage(cause));
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [me, selectedTenantId]);

  const statCards = me?.platform_admin
    ? [
        { title: '用户', value: counts.users, icon: <TeamOutlined /> },
        { title: '租户', value: counts.tenants, icon: <BankOutlined /> },
        { title: '应用', value: counts.applications, icon: <AppstoreOutlined /> },
        { title: '待审注册申请', value: counts.registrations, icon: <SolutionOutlined /> },
      ]
    : [
        { title: '成员', value: counts.members, icon: <TeamOutlined /> },
        { title: '待处理邀请', value: counts.invitations, icon: <SolutionOutlined /> },
        { title: '角色', value: counts.roles, icon: <SafetyCertificateOutlined /> },
        { title: '待审注册申请', value: counts.registrations, icon: <SolutionOutlined /> },
      ];

  return (
    <Spin spinning={loading}>
      <LionPageHeader
        title="管理总览"
        subtitle={me?.platform_admin ? '平台级身份与访问管理' : '租户级身份与访问管理'}
      />

      {error ? (
        <Alert type="error" showIcon message="部分统计数据加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}

      <Row gutter={[16, 16]}>
        {statCards.map((item) => (
          <Col xs={24} sm={12} xl={6} key={item.title}>
            <LionStatCard title={item.title} value={item.value ?? '—'} icon={item.icon} />
          </Col>
        ))}
      </Row>

      <Card title="管理员上下文" className="lioniam-m1-card">
        <Descriptions column={{ xs: 1, sm: 2 }} size="small">
          <Descriptions.Item label="管理员">{me?.display_name || '—'}</Descriptions.Item>
          <Descriptions.Item label="平台管理员">{me?.platform_admin ? '是' : '否'}</Descriptions.Item>
          <Descriptions.Item label="可管理租户">{me?.tenants.length ?? 0}</Descriptions.Item>
          <Descriptions.Item label="当前租户">{selectedTenant?.name || '—'}</Descriptions.Item>
        </Descriptions>
        {selectedTenant ? (
          <>
            <Paragraph style={{ marginTop: 16, marginBottom: 8 }}>
              <Text strong>当前租户权限</Text>
            </Paragraph>
            <div className="lioniam-tag-list">
              {selectedTenant.permissions.length > 0
                ? selectedTenant.permissions.map((permission) => (
                    <Tag key={permission}>{permission}</Tag>
                  ))
                : <Text type="secondary">该租户未授予当前管理员租户级权限。</Text>}
            </div>
          </>
        ) : null}
      </Card>
    </Spin>
  );
}
