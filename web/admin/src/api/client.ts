import { beginAdminLogin, getAccessToken } from '../auth/oauth';
import type { PageMeta, PageResult } from './types';

type Envelope<T> = {
  code: number;
  message: string;
  data: T;
  meta?: PageMeta;
  trace_id?: string;
};

export class ApiError extends Error {
  status: number;
  code: number;
  traceId?: string;

  constructor(status: number, code: number, message: string, traceId?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.traceId = traceId;
  }
}

let reauthStarted = false;

async function reauthorize() {
  if (reauthStarted) {
    return;
  }
  reauthStarted = true;
  try {
    await beginAdminLogin(`${window.location.pathname}${window.location.search}`);
  } catch {
    reauthStarted = false;
  }
}

function buildHeaders(init: RequestInit): HeadersInit {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  const token = getAccessToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return headers;
}

async function requestEnvelope<T>(path: string, init: RequestInit = {}): Promise<Envelope<T>> {
  const token = getAccessToken();
  if (!token) {
    void reauthorize();
    throw new ApiError(401, 40100, '登录已失效，正在重新登录');
  }
  let response: Response;
  try {
    response = await fetch(path, { ...init, headers: buildHeaders(init) });
  } catch (error) {
    throw new ApiError(0, 0, error instanceof Error ? error.message : '网络请求失败');
  }
  const text = await response.text();
  let payload: Envelope<T> | null = null;
  if (text) {
    try {
      payload = JSON.parse(text) as Envelope<T>;
    } catch {
      payload = null;
    }
  }
  if (response.status === 401) {
    void reauthorize();
    throw new ApiError(401, payload?.code ?? 40100, payload?.message ?? '登录已失效，正在重新登录', payload?.trace_id);
  }
  if (!response.ok || !payload || payload.code !== 0) {
    throw new ApiError(
      response.status,
      payload?.code ?? 0,
      payload?.message ?? `请求失败（HTTP ${response.status}）`,
      payload?.trace_id,
    );
  }
  return payload;
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const envelope = await requestEnvelope<T>(path, init);
  return envelope.data;
}

export async function apiPage<T>(path: string, init: RequestInit = {}): Promise<PageResult<T>> {
  const envelope = await requestEnvelope<T[]>(path, init);
  const items = envelope.data ?? [];
  return {
    items,
    meta: envelope.meta ?? { page: 1, size: items.length || 20, total: items.length, pages: 1 },
  };
}

export function withQuery(path: string, params: Record<string, string | number | undefined | null>) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      query.set(key, String(value));
    }
  });
  const text = query.toString();
  return text ? `${path}?${text}` : path;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.traceId ? `${error.message}（trace: ${error.traceId}）` : error.message;
  }
  return error instanceof Error ? error.message : '请求失败';
}

export function errorStatus(error: unknown): number {
  return error instanceof ApiError ? error.status : 0;
}
