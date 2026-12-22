export type AdminUser = {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
};

type PendingLogin = {
  verifier: string;
  state: string;
  nonce: string;
  returnTo: string;
};

const CLIENT_ID = (import.meta.env.VITE_IAM_ADMIN_CLIENT_ID ?? '').trim();
const PKCE_STORAGE_KEY = 'lioniam_admin_pkce';
const SCOPE = 'openid profile iam.runtime iam.admin';
const CALLBACK_PATH = '/admin/oauth/callback';

let accessToken = '';
let currentUser: AdminUser | null = null;
let inFlightCode = '';
let inFlightPromise: Promise<{ returnTo: string }> | null = null;
let completedCode = '';
let completedResult: { returnTo: string } | null = null;

export function getAdminClientID() {
  return CLIENT_ID;
}

export function getAccessToken() {
  return accessToken;
}

export function getCurrentUser() {
  return currentUser;
}

export function getCallbackURL() {
  return `${window.location.origin}${CALLBACK_PATH}`;
}

function base64URL(bytes: Uint8Array) {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function randomString(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64URL(bytes);
}

async function pkceChallenge(verifier: string) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64URL(new Uint8Array(digest));
}

function safeReturnTo(value: string) {
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/oauth/callback')) {
    return '/dashboard';
  }
  return value;
}

export async function beginAdminLogin(returnTo = '/dashboard') {
  if (!CLIENT_ID) {
    throw new Error('未配置 VITE_IAM_ADMIN_CLIENT_ID。请在仓库根目录运行 .\\setup-admin-client.bat（或 .\\dev-up.bat），然后重启管理后台开发服务器。');
  }
  const verifier = await randomString(48);
  const state = await randomString(16);
  const nonce = await randomString(16);
  const pending: PendingLogin = {
    verifier,
    state,
    nonce,
    returnTo: safeReturnTo(returnTo),
  };
  sessionStorage.setItem(PKCE_STORAGE_KEY, JSON.stringify(pending));
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: getCallbackURL(),
    scope: SCOPE,
    state,
    nonce,
    code_challenge: await pkceChallenge(verifier),
    code_challenge_method: 'S256',
  });
  window.location.assign(`/oauth2/authorize?${params.toString()}`);
}

export async function completeAdminLogin(code: string, state: string) {
  if (code === completedCode && completedResult) {
    return completedResult;
  }
  if (code === inFlightCode && inFlightPromise) {
    return inFlightPromise;
  }
  inFlightCode = code;
  inFlightPromise = (async () => {
    if (!CLIENT_ID) {
      throw new Error('未配置 VITE_IAM_ADMIN_CLIENT_ID。请在仓库根目录运行 .\\setup-admin-client.bat（或 .\\dev-up.bat），然后重启管理后台开发服务器。');
    }
    const rawPending = sessionStorage.getItem(PKCE_STORAGE_KEY);
    sessionStorage.removeItem(PKCE_STORAGE_KEY);
    if (!rawPending) {
      throw new Error('登录会话已失效，请重新登录');
    }
    let pending: PendingLogin;
    try {
      pending = JSON.parse(rawPending) as PendingLogin;
    } catch {
      throw new Error('登录会话数据无效，请重新登录');
    }
    if (!pending.state || pending.state !== state) {
      throw new Error('登录状态校验失败，请重新登录');
    }
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: getCallbackURL(),
      client_id: CLIENT_ID,
      code_verifier: pending.verifier,
    });
    const tokenResponse = await fetch('/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    });
    const tokenPayload = (await tokenResponse.json()) as {
      access_token?: string;
      error?: string;
      error_description?: string;
    };
    if (!tokenResponse.ok || !tokenPayload.access_token) {
      throw new Error(tokenPayload.error_description || tokenPayload.error || '登录失败');
    }
    accessToken = tokenPayload.access_token;
    const userResponse = await fetch('/oauth2/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!userResponse.ok) {
      accessToken = '';
      throw new Error('无法获取登录用户信息');
    }
    currentUser = (await userResponse.json()) as AdminUser;
    return { returnTo: safeReturnTo(pending.returnTo) };
  })();
  try {
    const result = await inFlightPromise;
    completedCode = code;
    completedResult = result;
    return result;
  } finally {
    if (inFlightCode === code) {
      inFlightCode = '';
      inFlightPromise = null;
    }
  }
}

export async function logoutAdmin() {
  accessToken = '';
  currentUser = null;
  completedCode = '';
  completedResult = null;
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    post_logout_redirect_uri: `${window.location.origin}/admin/`,
    state: await randomString(16),
  });
  window.location.assign(`/oauth2/logout?${params.toString()}`);
}
