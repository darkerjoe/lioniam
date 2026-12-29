import { ApiError, getCSRFToken, request, setCSRFToken } from './http';

export type AuthUser = {
  id: string;
  display_name: string;
  email: string;
};

export type AuthSessionData = {
  authenticated: boolean;
  user?: AuthUser;
  csrf_token: string;
};

export type Branding = {
  display_name?: string | null;
  primary_color?: string | null;
  logo_url?: string | null;
  terms_url?: string | null;
  privacy_url?: string | null;
};

export type AuthFlowData = {
  request_id: string;
  app: {
    app_id: string;
    slug: string;
    name: string;
    branding: Branding;
  };
  scopes: string[];
  logged_in: boolean;
  expires_at: string;
};

export type AuthLoginResponse = {
  user: AuthUser;
  redirect_to: string | null;
};

export type AuthMethodsData = {
  request_id: string;
  methods: string[];
};

export type SMSStartResponse = {
  challenge_id: string;
  expires_at: string;
};

export type WeChatStartResponse = {
  authorization_url: string;
  challenge_id: string;
  expires_at: string;
};

export type Authenticator = {
  id: string;
  method: string;
  driver: string;
  provider_id?: string;
  identifier: string;
  status: string;
  verified_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
};

export async function getFlow(requestID: string): Promise<AuthFlowData> {

  const query = new URLSearchParams({ request_id: requestID });
  const response = await request<AuthFlowData>(`/v1/auth/flow?${query.toString()}`);
  return response.data;
}

export async function getSession(): Promise<AuthSessionData> {
  const response = await request<AuthSessionData>('/v1/auth/session');
  setCSRFToken(response.data.csrf_token);
  return response.data;
}

export async function ensureCSRFToken(): Promise<string> {
  const current = getCSRFToken();
  if (current) {
    return current;
  }
  const session = await getSession();
  return session.csrf_token;
}

async function post<T>(path: string, payload: Record<string, unknown>): Promise<T> {
  await ensureCSRFToken();
  const response = await request<T>(path, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return response.data;
}

export async function loginPassword(input: { identifier: string; password: string; request_id?: string }) {
  return post<AuthLoginResponse>('/v1/auth/password/login', input);
}

export async function getAuthMethods(requestID?: string): Promise<AuthMethodsData> {
  const query = requestID ? `?${new URLSearchParams({ request_id: requestID }).toString()}` : '';
  const response = await request<AuthMethodsData>(`/v1/auth/methods${query}`);
  return response.data;
}

export async function startSMS(input: { phone: string; provider?: string; request_id?: string }) {
  return post<SMSStartResponse>('/v1/auth/sms/start', input);
}

export async function loginSMS(input: { challenge_id: string; code: string }) {
  return post<AuthLoginResponse>('/v1/auth/sms/login', input);
}

export async function startWeChat(requestID: string, provider?: string) {
  const params = new URLSearchParams({ request_id: requestID });
  if (provider) {
    params.set('provider', provider);
  }
  const response = await request<WeChatStartResponse>(`/v1/auth/wechat/start?${params.toString()}`);
  return response.data;
}

export async function logout() {
  await ensureCSRFToken();
  await request<Record<string, never>>('/v1/auth/logout', { method: 'POST', body: '{}' });
  setCSRFToken('');
}

async function remove<T>(path: string): Promise<T> {
  await ensureCSRFToken();
  const response = await request<T>(path, { method: 'DELETE' });
  return response.data;
}

export async function listAuthenticators(): Promise<Authenticator[]> {
  const response = await request<{ items: Authenticator[] }>('/v1/auth/account/authenticators');
  return response.data.items;
}

export async function startSMSBinding(phone: string) {
  return post<SMSStartResponse>('/v1/auth/account/authenticators/sms/start', { phone });
}

export async function completeSMSBinding(challengeID: string, code: string) {
  return post<Authenticator>('/v1/auth/account/authenticators/sms/complete', {
    challenge_id: challengeID,
    code,
  });
}

export async function startWeChatBinding(provider?: string) {
  return post<WeChatStartResponse>('/v1/auth/account/authenticators/wechat/start', provider ? { provider } : {});
}

export async function startEmailBinding(email: string) {
  return post<SMSStartResponse>('/v1/auth/account/authenticators/email/start', { email });
}

export async function completeEmailBinding(challengeID: string, code: string) {
  return post<Authenticator>('/v1/auth/account/authenticators/email/complete', {
    challenge_id: challengeID,
    code,
  });
}

export async function removeAuthenticator(authenticatorID: string) {
  return remove<{ removed: boolean }>(`/v1/auth/account/authenticators/${encodeURIComponent(authenticatorID)}`);
}

export async function activate(token: string, password: string) {
  return post<{ activated: boolean; redirect_to: string }>('/v1/auth/activate', { token, password });
}

export async function forgotPassword(email: string) {
  return post<{ accepted: boolean }>('/v1/auth/forgot', { email });
}

export async function resetPassword(token: string, password: string) {
  return post<{ reset: boolean }>('/v1/auth/reset', { token, password });
}

export function friendlyError(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case 40000:
        return '请求参数有误，请检查后重试。';
      case 41001:
        return '账号或密码不正确。';
      case 41002:
        return '账号当前不可用。';
      case 41003:
        return '会话已失效，请重新登录。';
      case 41004:
        return '链接无效或已过期，请重新获取。';
      case 41005:
        return '该邮箱或账号已存在，或已绑定。';
      case 42900:
        return '尝试次数过多，请稍后再试。';
      case 40300:
        return '请求校验失败，请刷新页面后重试。';
      case 50000:
        return '服务内部错误，请稍后重试。';
      case 50300:
        return '认证服务暂不可用，请稍后重试。';
      default:
        return error.message || '操作失败，请稍后重试。';
    }
  }
  if (error instanceof Error) {
    return error.message || '操作失败，请稍后重试。';
  }
  return '操作失败，请稍后重试。';
}
