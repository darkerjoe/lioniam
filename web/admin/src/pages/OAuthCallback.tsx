import { Result } from 'antd';

export function OAuthCallback() {
  return (
    <Result
      status="info"
      title="OAuth 回调"
      subTitle="管理后台的授权码 + PKCE 登录将在 M3 接入；当前为 M1 工程骨架。"
    />
  );
}
