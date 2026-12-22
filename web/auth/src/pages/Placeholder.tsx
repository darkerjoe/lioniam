import { Card, Empty, Typography } from 'antd';

type PlaceholderProps = {
  title: string;
  description: string;
};

export function Placeholder({ title, description }: PlaceholderProps) {
  return (
    <Card className="auth-card" title={title} bordered={false}>
      <Empty
        description={
          <Typography.Text type="secondary">
            {description}（M1 工程骨架，后续里程碑接入）
          </Typography.Text>
        }
      />
    </Card>
  );
}
