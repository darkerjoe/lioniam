import { Card, Col, Row, Typography } from 'antd';
import { AppstoreOutlined, BankOutlined, SafetyCertificateOutlined, TeamOutlined } from '@ant-design/icons';
import { LionPageHeader, LionStatCard } from '@dmt/lionui-react';

const { Paragraph, Text } = Typography;

export function Dashboard() {
  return (
    <div>
      <LionPageHeader title="总览" subtitle="LionIAM 管理后台 · M1 工程骨架" />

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
          当前为 <Text strong>M1 工程骨架</Text>：仅完成路由、主题、LionUI 布局与构建链路。
          数据接入、OAuth 登录和业务管理页面在后续里程碑实现。
        </Paragraph>
        <Text type="secondary">管理接口与权限校验以服务端为最终边界；此页面不包含任何演示业务数据。</Text>
      </Card>
    </div>
  );
}
