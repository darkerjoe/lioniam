import { Card, Col, Row, Typography } from 'antd';
import { AppstoreOutlined, BankOutlined, SafetyCertificateOutlined, TeamOutlined } from '@ant-design/icons';
import { LionPageHeader, LionStatCard } from '@dmt/lionui-react';

const { Paragraph, Text } = Typography;

export function Dashboard() {
  return (
    <div>
      <LionPageHeader title="总览" subtitle="LionIAM 管理后台 · M3 登录壳" />

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} xl={6}>
          <LionStatCard title="用户" value="—" icon={<TeamOutlined />} />
        </Col>
        <Col xs={24} sm={12} xl={6}>
          <LionStatCard title="租户" value="—" icon={<BankOutlined />} />
        </Col>
        <Col xs={24} sm={12} xl={6}>
          <LionStatCard title="应用" value="—" icon={<AppstoreOutlined />} />
        </Col>
        <Col xs={24} sm={12} xl={6}>
          <LionStatCard title="待审注册申请" value="—" icon={<SafetyCertificateOutlined />} />
        </Col>
      </Row>

      <Card title="当前阶段" className="lioniam-m1-card">
        <Paragraph>
          当前为 <Text strong>M3 登录壳</Text>：已接入 <Text code>iam-admin</Text> 公开客户端的授权码 + PKCE 登录，
          访问令牌只保存在本页面内存中。
        </Paragraph>
        <Text type="secondary">管理接口与权限校验以服务端为最终边界；业务管理页面在 M4 接入，此页面不包含任何演示业务数据。</Text>
      </Card>
    </div>
  );
}
