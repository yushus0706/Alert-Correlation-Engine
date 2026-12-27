import type {
  AttackStoryDetail,
  AuditLogEntry,
  BenchmarksResponse,
  DemoAccountInfo,
  RawAlertsResponse,
  ScoreWeights,
  StoriesResponse,
  TriageAction,
  TriageResponse,
  UploadCsvResponse,
  UserProfile,
  UserRole,
} from './types';

function readCookie(name: string): string | null {
  const escaped = name.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&');
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}, includeCsrf = false): Promise<T> {
  const headers = new Headers(init.headers);
  if (includeCsrf) {
    const csrf = readCookie('soc_csrf_token');
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const payload = await res.json();
      if (typeof payload?.detail === 'string') {
        detail = payload.detail;
      }
    } catch {
      // keep fallback message
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

export const api = {
  getDemoAccounts: () => request<DemoAccountInfo[]>('/api/auth/demo-accounts'),
  demoLogin: (role: UserRole) =>
    request<UserProfile>(`/api/auth/demo-login/${role}`, { method: 'POST' }),
  login: (username: string, password: string) =>
    request<UserProfile>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),
  me: () => request<UserProfile>('/api/auth/me'),

  getRawAlerts: (params: {
    page: number;
    pageSize: number;
    search?: string;
    alertType?: string;
    severity?: string;
  }) => {
    const qs = new URLSearchParams({
      page: String(params.page),
      page_size: String(params.pageSize),
    });
    if (params.search?.trim()) qs.set('search', params.search.trim());
    if (params.alertType && params.alertType !== 'all') qs.set('alert_type', params.alertType);
    if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
    return request<RawAlertsResponse>(`/api/alerts/raw?${qs.toString()}`);
  },

  getStories: () => request<StoriesResponse>('/api/stories'),
  getStoryDetail: (storyId: string) =>
    request<AttackStoryDetail>(`/api/stories/${encodeURIComponent(storyId)}`),

  rescore: (weights: ScoreWeights) =>
    request<StoriesResponse>(
      '/api/stories/rescore',
      { method: 'POST', body: JSON.stringify(weights) },
      true,
    ),

  triageStory: (storyId: string, action: TriageAction, note: string) =>
    request<TriageResponse>(
      `/api/stories/${encodeURIComponent(storyId)}/triage`,
      { method: 'POST', body: JSON.stringify({ action, note }) },
      true,
    ),

  uploadCsv: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    return request<UploadCsvResponse>('/api/upload/csv', { method: 'POST', body: form }, true);
  },

  getBenchmarks: () => request<BenchmarksResponse>('/api/benchmarks'),
  getAuditLogs: () => request<AuditLogEntry[]>('/api/audit'),
};

export { ApiError };
