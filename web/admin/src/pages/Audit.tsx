import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Input, Select, Space, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import { LionPageHeader } from '@togoker/lionui-react';
import { errorMessage } from '../api/client';
import { listAuditEvents } from '../api/admin';
import type { AuditEvent } from '../api/types';
import { useAdmin } from '../auth/AdminContext';
import { formatDateTime } from '../utils/format';

const { Text } = Typography;

const actorTypeOptions = [
  { value: '', label: '全部主体' },
  { value: 'user', label: 'user' },
  { value: 'app', label: 'app' },
  { value: 'system', label: 'system' },
  { value: 'anonymous', label: 'anonymous' },
];

const resultColor: Record<string, string> = {
  success: 'green',
  denied: 'red',
  error: 'orange',
};

export function Audit() {
  const { me, selectedTenantId } = useAdmin();
  const isPlatform = Boolean(me?.platform_admin);
  const [tenantFilter, setTenantFilter] = useState(selectedTenantId);
  const [actorType, setActorType] = useState('');
  const [appliedActorType, setAppliedActorType] = useState('');
  const [action, setAction] = useState('');
  const [appliedAction, setAppliedAction] = useState('');
  const [actorId, setActorId] = useState('');
  const [appliedActorId, setAppliedActorId] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [rows, setRows] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (selectedTenantId) {
      setTenantFilter(selectedTenantId);
      setPage(1);
    }
  }, [selectedTenantId]);

  const load = useCallback(async () => {
    if (!isPlatform && !tenantFilter && !selectedTenantId) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const result = await listAuditEvents({
        tenantId: isPlatform ? tenantFilter || undefined : (tenantFilter || selectedTenantId),
        actorType: appliedActorType || undefined,
        actorId: appliedActorId || undefined,
        action: appliedAction || undefined,
        page,
        size,
      });
      setRows(result.items);
      setTotal(result.meta.total);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [appliedAction, appliedActorId, appliedActorType, isPlatform, page, selectedTenantId, size, tenantFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const applyFilters = () => {
    setAppliedActorType(actorType);
    setAppliedAction(action);
    setAppliedActorId(actorId);
    setPage(1);
  };

  const reset = () => {
    setActorType('');
    setAppliedActorType('');
    setAction('');
    setAppliedAction('');
    setActorId('');
    setAppliedActorId('');
    setPage(1);
  };

  const columns: ColumnsType<AuditEvent> = [
    {
      title: '时间',
      dataIndex: 'occurred_at',
      key: 'occurred_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '动作',
      dataIndex: 'action',
      key: 'action',
      width: 190,
      render: (value: string) => <Text code>{value}</Text>,
    },
    {
      title: '主体',
      key: 'actor',
      width: 190,
      render: (_, event) => (
        <Space direction="vertical" size={2}>
          <Tag>{event.actor_type}</Tag>
          <Text type="secondary">{event.actor_id || '—'}</Text>
        </Space>
      ),
    },
    {
      title: '目标',
      key: 'target',
      width: 190,
      render: (_, event) => (
        <Space direction="vertical" size={2}>
          <Text>{event.target_type || '—'}</Text>
          <Text type="secondary">{event.target_id || '—'}</Text>
        </Space>
      ),
    },
    {
      title: '结果',
      dataIndex: 'result',
      key: 'result',
      width: 90,
      render: (value: string) => <Tag color={resultColor[value]}>{value}</Tag>,
    },
    {
      title: '原因',
      dataIndex: 'reason',
      key: 'reason',
      render: (value: string | null) => value || '—',
    },
  ];

  return (
    <>
      <LionPageHeader title="审计" subtitle="认证、管理与敏感授权事件" />
      <Space wrap style={{ marginBottom: 16 }}>
        <Select
          style={{ width: 190 }}
          value={tenantFilter}
          aria-label="审计租户筛选"
          options={[
            ...(isPlatform ? [{ value: '', label: '全部租户' }] : []),
            ...(me?.tenants ?? []).map((tenant) => ({ value: tenant.tenant_id, label: tenant.name })),
          ]}
          onChange={(value) => {
            setTenantFilter(value);
            setPage(1);
          }}
        />
        <Select
          style={{ width: 130 }}
          value={actorType}
          options={actorTypeOptions}
          onChange={(value) => setActorType(value)}
          aria-label="主体类型"
        />
        <Input
          placeholder="按 actor_id 过滤"
          allowClear
          style={{ width: 220 }}
          value={actorId}
          onChange={(event) => setActorId(event.target.value)}
          onPressEnter={applyFilters}
        />
        <Input
          placeholder="按 action 过滤"
          allowClear
          style={{ width: 220 }}
          value={action}
          onChange={(event) => setAction(event.target.value)}
          onPressEnter={applyFilters}
        />
        <Button type="primary" onClick={applyFilters}>查询</Button>
        <Button icon={<ReloadOutlined />} onClick={reset}>重置</Button>
      </Space>
      {error ? (
        <Alert type="error" showIcon message="审计事件加载失败" description={error} style={{ marginBottom: 16 }} />
      ) : null}
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        scroll={{ x: 1050 }}
        expandable={{
          expandedRowRender: (record) => (
            <pre className="lioniam-json">{JSON.stringify(record.metadata ?? {}, null, 2)}</pre>
          ),
        }}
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
    </>
  );
}
