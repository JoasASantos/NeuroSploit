const TOKEN_KEY = 'neurosploit.token';

export const auth = {
  get token() {
    return localStorage.getItem(TOKEN_KEY);
  },
  set(token: string | null) {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  },
};

/** The organization a token works in ('' for the personal space). */
const spaceOf = (token: string | null): string => {
  try {
    return JSON.parse(atob(token!.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))).org || '';
  } catch {
    return '';
  }
};
export const currentSpace = () => spaceOf(auth.token);
// Tabs share the sign-in. When another one moves to a different space this one follows, or it would go on showing
// one space while saving to the other.
window.addEventListener('storage', (e) => {
  if (e.key === TOKEN_KEY && e.newValue && spaceOf(e.oldValue) !== spaceOf(e.newValue)) location.assign('/chat');
});

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let onUnauthorized: () => void = () => {};
export const setUnauthorizedHandler = (fn: () => void) => (onUnauthorized = fn);

/**
 * Fetch a file and hand it to the browser as a download.
 *
 * Not an `<a href>`: this API authenticates with a Bearer header, and a plain link cannot carry
 * one. Putting the token in the query string would work and is the wrong trade — a credential in a
 * URL ends up in the server log, in the browser history and in whatever sits in front of it.
 *
 * So the request is made with the header, and the response becomes an object URL for one click. The
 * filename comes from Content-Disposition, because the server is what knows the engagement's name
 * and the date it rendered.
 */
export async function download(path: string, fallbackName: string): Promise<void> {
  const res = await fetch(`/api${path}`, {
    headers: { ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    let why = text;
    try { why = JSON.parse(text).error || text; } catch { /* not JSON: show what came back */ }
    throw new ApiError(res.status, why || `${res.status} ${res.statusText}`);
  }
  const named = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1];
  const url = URL.createObjectURL(await res.blob());
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = named || fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    // Revoked on the next tick: the click is synchronous but the fetch of the object URL is not.
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch {
    // An HTML page instead of JSON: the dev proxy or a restarting server answered, not the API.
    throw new ApiError(res.status || 502, res.status >= 500 || res.status === 0 ? 'NeuroSploit did not answer (it may be restarting). Try again in a moment.' : `Unexpected answer from the server (${res.status}).`);
  }
  if (res.status === 401 && !path.startsWith('/auth/')) {
    // No longer in that organization, but still signed in: back to the personal space.
    auth.set(data?.personal || null);
    if (data?.personal) location.assign('/chat');
    else onUnauthorized();
  }
  if (!res.ok) throw new ApiError(res.status, data?.error || res.statusText);
  return data as T;
}

export const api = {
  get: <T>(p: string, signal?: AbortSignal) => request<T>('GET', p, undefined, signal),
  post: <T>(p: string, b?: unknown) => request<T>('POST', p, b ?? {}),
  put: <T>(p: string, b: unknown) => request<T>('PUT', p, b),
  patch: <T>(p: string, b: unknown) => request<T>('PATCH', p, b),
  del: <T>(p: string) => request<T>('DELETE', p),
};

/** Stream an NDJSON endpoint, calling `onLine` for each parsed object. */
export async function streamNdjson(
  path: string,
  opts: { method?: string; body?: unknown; signal?: AbortSignal; onLine: (o: any) => void },
): Promise<void> {
  const res = await fetch(`/api${path}`, {
    method: opts.method || 'GET',
    headers: {
      ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}),
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    signal: opts.signal,
  });
  if (!res.ok || !res.body) {
    const t = await res.text().catch(() => '');
    let msg = res.statusText;
    try {
      msg = JSON.parse(t).error || msg;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, msg);
  }
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i: number;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (line) opts.onLine(JSON.parse(line));
    }
  }
  if (buf.trim()) opts.onLine(JSON.parse(buf));
}
