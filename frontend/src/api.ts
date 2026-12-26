// AegisNova API client.
//
// Every call surfaces a typed ApiError (status + parsed detail). The UI
// feature-detects 404/501 responses so an older backend degrades with an
// honest message instead of fabricated data.

const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';

let token: string | null = null;
let refreshToken: string | null = null;
let tokenChangeHandler: ((value: string | null) => void) | null = null;
let refreshInFlight: Promise<boolean> | null = null;

export const setToken = (value: string | null) => {
  token = value;
  if (value === null) refreshToken = null;
};
export const setRefreshToken = (value: string | null) => {
  refreshToken = value;
};
export const setTokenChangeHandler = (
  handler: ((value: string | null) => void) | null,
) => {
  tokenChangeHandler = handler;
};

/** Rotate the refresh token once when an authenticated API call expires.
 * Tokens stay in memory; a full page reload intentionally requires sign-in. */
async function rotateRefreshToken(): Promise<boolean> {
  if (!refreshToken) return false;
  if (refreshInFlight) return refreshInFlight;
  const currentRefreshToken = refreshToken;
  refreshInFlight = (async () => {
    try {
      const response = await fetch(`${API}/api/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: currentRefreshToken }),
      });
      if (!response.ok) throw new Error('Refresh rejected');
      const data = await response.json();
      if (typeof data?.access_token !== 'string' || typeof data?.refresh_token !== 'string') {
        throw new Error('Invalid refresh response');
      }
      token = data.access_token;
      refreshToken = data.refresh_token;
      tokenChangeHandler?.(token);
      return true;
    } catch {
      token = null;
      refreshToken = null;
      tokenChangeHandler?.(null);
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export class ApiError extends Error {
  status: number;
  detail: unknown;
  data: any;
  constructor(message: string, status: number, detail: unknown, data: any) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
    this.data = data;
  }
  /** True when the backend route does not exist (yet) on this deployment. */
  get unavailable() {
    return this.status === 404 || this.status === 501;
  }
}

function errMessage(data: any, status: number): string {
  const d = data?.detail ?? data?.error;
  if (typeof d === 'string') return d;
  if (Array.isArray(d))
    return d
      .map((x) => (typeof x === 'string' ? x : (x?.msg ?? JSON.stringify(x))))
      .join('; ');
  if (d && typeof d === 'object') return d.message ?? d.msg ?? d.code ?? JSON.stringify(d);
  if (typeof data?.message === 'string') return data.message;
  return `Request failed (${status})`;
}

/** Login may answer 401 with detail "mfa_required" (string or object form). */
export function isMfaRequired(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  const d: any = err.detail;
  if (typeof d === 'string') return d === 'mfa_required' || d.includes('mfa_required');
  if (d && typeof d === 'object')
    return d.code === 'mfa_required' || d.error === 'mfa_required' || d.mfa_required === true;
  return err.data?.mfa_required === true;
}

async function request(
  path: string,
  options: RequestInit = {},
  allowRefresh = true,
): Promise<any> {
  const headers = new Headers(options.headers);
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (options.body && !(options.body instanceof FormData))
    headers.set('Content-Type', 'application/json');
  let res: Response;
  try {
    res = await fetch(`${API}${path}`, { ...options, headers });
  } catch {
    throw new ApiError('Cannot reach the AegisNova API. Check that the backend is running.', 0, null, null);
  }
  if (res.status === 401 && allowRefresh &&
      refreshToken && path !== '/api/auth/refresh' &&
      !path.startsWith('/api/auth/login') &&
      !path.startsWith('/api/auth/register')) {
    if (await rotateRefreshToken()) return request(path, options, false);
  }
  if (res.status === 204) return null;
  const text = await res.text().catch(() => '');
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text.slice(0, 300) };
    }
  }
  if (!res.ok) throw new ApiError(errMessage(data, res.status), res.status, data?.detail ?? data?.error, data);
  return data;
}

const post = (path: string, body?: unknown) =>
  request(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });

/** Authenticated file download (report JSON/PDF) via blob + object URL. */
async function download(path: string, fallbackName: string, allowRefresh = true): Promise<void> {
  const headers = new Headers();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  let res: Response;
  try {
    res = await fetch(`${API}${path}`, { headers });
  } catch {
    throw new ApiError('Cannot reach the AegisNova API. Check that the backend is running.', 0, null, null);
  }
  if (res.status === 401 && allowRefresh && refreshToken) {
    if (await rotateRefreshToken()) return download(path, fallbackName, false);
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    let data: any = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text ? { detail: text.slice(0, 300) } : null;
    }
    throw new ApiError(errMessage(data, res.status), res.status, data?.detail ?? data?.error, data);
  }
  const blob = await res.blob();
  const disposition = res.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
  const name = match ? decodeURIComponent(match[1]) : fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoke after the click has been dispatched.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const api = {
  // --- Auth (existing) ---
  register: (body: unknown) => post('/api/auth/register', body),
  login: (body: unknown) => post('/api/auth/login', body),
  me: () => request('/api/auth/me'),
  // Existing backend semantics: POST /api/auth/logout revokes every token
  // issued for the account, i.e. it signs out all sessions.
  logout: () => post('/api/auth/logout'),
  logoutAll: () => post('/api/auth/sessions/revoke-all'),
  // Session listing is feature-detected: 404 means "not offered here".
  sessions: () => request('/api/auth/sessions'),

  // --- Email verification ---
  verifyEmailRequest: (email: string) => post('/api/auth/verify-email/request', { email }),
  verifyEmail: (tokenValue: string) => post('/api/auth/verify-email', { token: tokenValue }),

  // --- Password reset ---
  passwordResetRequest: (email: string) => post('/api/auth/password-reset/request', { email }),
  passwordResetConfirm: (tokenValue: string, newPassword: string) =>
    post('/api/auth/password-reset/confirm', { token: tokenValue, new_password: newPassword }),

  // --- MFA / TOTP ---
  mfaStatus: () => request('/api/auth/mfa'),
  mfaSetup: () => post('/api/auth/mfa/setup', {}),
  mfaEnable: (code: string) => post('/api/auth/mfa/enable', { code }),
  mfaDisable: (password: string, code: string) => post('/api/auth/mfa/disable', { password, code }),

  // --- Dashboard & scans (existing) ---
  dashboard: () => request('/api/dashboard'),
  scans: () => request('/api/scans'),
  detail: (id: number) => request(`/api/scans/${id}`),
  deleteScan: (id: number) => request(`/api/scans/${id}`, { method: 'DELETE' }),
  url: (url: string) => post('/api/scans/url', { url }),
  email: (content: string) => post('/api/scans/email', { content }),
  network: (scope: string) => post('/api/scans/network', { scope }),
  file: (file: File) => {
    const f = new FormData();
    f.append('file', file);
    return request('/api/scans/file', { method: 'POST', body: f });
  },

  // --- Report export: authenticated blob downloads ---
  downloadReport: (id: number, format: 'json' | 'pdf') =>
    download(`/api/scans/${id}/report.${format}`, `aegisnova-report-${id}.${format}`),

  // --- Threat intelligence (optional providers) ---
  threatIntelStatus: () => request('/api/threat-intel/status'),
  threatIntelLookup: (kind: string, value: string) => post('/api/threat-intel/lookup', { kind, value }),

  // --- Learning progress ---
  learningProgress: () => request('/api/learning/progress'),
  saveLearningProgress: (body: unknown) => post('/api/learning/progress', body),

  // --- Assistant (server; reply carries honest mode/provider labels) ---
  assistant: (message: string, history: { role: string; content: string }[]) =>
    post('/api/assistant', { message, history }),

  ip: (ip: string) => post('/api/scans/ip', { ip }),
  overview: () => request('/api/dashboard/overview'),
  news: () => request('/api/news'),
  newsRefresh: () => post('/api/news/refresh', {}),
  bookmark: (id: number) => post(`/api/news/bookmarks/${id}`, {}),
  alerts: () => request('/api/alerts'),
  alertPatch: (id: number, status: string) => request(`/api/alerts/${id}`, {method:'PATCH', body: JSON.stringify({status})}),
  simulator: () => request('/api/simulator'),
  simAnswer: (scenario_id: number, choice: number) => post('/api/simulator/answer', {scenario_id, choice}),
  devices: () => request('/api/devices'),
  deviceAdd: (body: unknown) => post('/api/devices', body),
  assets: () => request('/api/assets'),
  assetAdd: (body: unknown) => post('/api/assets', body),
  vulns: () => request('/api/vulnerabilities'),
  vulnAdd: (body: unknown) => post('/api/vulnerabilities', body),
  threats: () => request('/api/threats'),
  // --- Admin ---
  admin: (limit = 50, offset = 0) => request(`/api/admin/overview?limit=${limit}&offset=${offset}`),
  adminHealth: () => request('/api/admin/health'),
  adminUpdateUser: (id: number, body: { role?: string; is_active?: boolean }) =>
    request(`/api/admin/users/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
};
