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

export const CSRF_HEADER = 'X-CSRF-Token';

export async function request<T>(path: string, init: RequestInit = {}): Promise<Envelope<T>> {
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...init.headers,
    },
  });
  const body = (await response.json()) as Envelope<T>;
  if (!response.ok || body.code !== 0) {
    throw new Error(body.message || `request failed: ${response.status}`);
  }
  return body;
}
