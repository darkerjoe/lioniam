export type Envelope<T> = {
  code: number;
  message: string;
  data: T;
  meta?: {
    page: number;
    size: number;
    total: number;
    pages: number;
  };
  trace_id?: string;
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: number;

  constructor(status: number, code: number, message: string) {
    super(message || '请求失败');
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export const CSRF_HEADER = 'X-CSRF-Token';

let csrfToken = '';

export function setCSRFToken(token: string) {
  csrfToken = token;
}

export function getCSRFToken() {
  return csrfToken;
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<Envelope<T>> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers.set(CSRF_HEADER, csrfToken);
  }
  const response = await fetch(path, {
    ...init,
    method,
    credentials: 'include',
    headers,
  });
  let body: Envelope<T> | undefined;
  try {
    body = (await response.json()) as Envelope<T>;
  } catch {
    body = undefined;
  }
  if (!response.ok || !body || body.code !== 0) {
    throw new ApiError(response.status, body?.code ?? response.status * 100, body?.message ?? '请求失败');
  }
  return body;
}
