import { Card, Empty, Typography } from 'antd';
import { LionPageHeader } from '@togoker/lionui-react';

type PlaceholderProps = {
  title: string;
  subtitle: string;
};

export function Placeholder({ title, subtitle }: PlaceholderProps) {
  return (
    <div>
      <LionPageHeader title={title} subtitle={subtitle} />
      <Card>
        <Empty
          description={
            <Typography.Text type="secondary">
              M1 工程骨架：页面入口已确定，业务功能将在后续里程碑接入。
            </Typography.Text>
          }
        />
      </Card>
    </div>
  );
}
