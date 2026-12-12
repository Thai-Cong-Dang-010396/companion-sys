import type {
  AgeTierId,
  AppCategory,
  AppRule,
  ChildRequest,
  RemoteCommandNotice,
  TaskRewardItem,
  WebCategoryRule,
  WebPolicy,
} from '../types';
import type { OgkMockAdapter } from './mockAdapter';
import type {
  AgentEnrollPayload,
  AgentEnrollResponse,
  AgentStatusResponse,
  AuditLogEntry,
  BenchmarkDatasetConfig,
  BlockedProcessPopup,
  CategoryBudgetInput,
  ChildProfileItem,
  CreateChildProfilePayload,
  CreateTaskRewardPayload,
  DeleteChildProfileResponse,
  DemoSimulateAction,
  DnsBenchmarkResult,
  DnsProxyStats,
  DnsTestResult,
  DomainCatalogResponse,
  EnrollmentCodeResponse,
  EnrollmentCodeStatusResponse,
  OgkActiveMode,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
  ParentLoginResult,
  SubmitRequestPayload,
  TotpSetupBundle,
  UpdateAgeProfilePayload,
  UpdateBenchmarkDatasetPayload,
  UpdateChildProfilePayload,
  UpdateDeviceProfilePayload,
  UpsertDomainCatalogEntryPayload,
  WipeChildDataResponse,
} from './types';

export class OgkHttpError extends Error {
  public readonly status: number;
  public readonly mode: OgkActiveMode;
  public readonly endpoint: string;
  public readonly details?: unknown;

  constructor(params: {
    message: string;
    status: number;
    mode: OgkActiveMode;
    endpoint: string;
    details?: unknown;
  }) {
    super(params.message);
    this.name = 'OgkHttpError';
    this.status = params.status;
    this.mode = params.mode;
    this.endpoint = params.endpoint;
    this.details = params.details;
  }
}

let memoryCsrfToken = '';

function readCookieValue(name: string): string {
  if (typeof document === 'undefined' || !document.cookie) return '';
  const prefix = `${name}=`;
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return '';
}

async function performJsonFetch<T>(params: {
  baseUrl: string;
  path: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  headers: Record<string, string>;
  body?: unknown;
  timeoutMs: number;
  mode: OgkActiveMode;
  signal?: AbortSignal;
}): Promise<T> {
  if (!params.baseUrl) {
    throw new OgkHttpError({
      message:
        params.mode === 'parent'
          ? 'Thiếu cấu hình OGK-Server URL (VITE_OGK_SERVER_URL).'
          : 'Thiếu cấu hình cổng Agent cục bộ (VITE_OGK_AGENT_PORT).',
      status: 0,
      mode: params.mode,
      endpoint: params.path,
    });
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), params.timeoutMs);

  const forwardAbort = () => controller.abort();
  if (params.signal) {
    if (params.signal.aborted) {
      controller.abort();
    } else {
      params.signal.addEventListener('abort', forwardAbort, { once: true });
    }
  }

  const url = `${params.baseUrl}${params.path}`;

  try {
    const isMutating =
      params.method === 'POST' ||
      params.method === 'PUT' ||
      params.method === 'PATCH' ||
      params.method === 'DELETE';
    const csrfVal =
      params.mode === 'parent'
        ? memoryCsrfToken || readCookieValue('ogk_csrf')
        : '';

    const response = await fetch(url, {
      method: params.method,
      credentials: params.mode === 'parent' ? 'include' : 'same-origin',
      headers: {
        Accept: 'application/json',
        ...(params.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(isMutating && csrfVal && !params.headers['X-CSRF-Token']
          ? { 'X-CSRF-Token': csrfVal }
          : {}),
        ...params.headers,
      },
      body: params.body !== undefined ? JSON.stringify(params.body) : undefined,
      signal: controller.signal,
    });

    const contentType = response.headers.get('content-type') ?? '';
    const isJson = contentType.includes('application/json');
    const payload = isJson ? await response.json().catch(() => null) : await response.text().catch(() => null);

    if (!response.ok) {
      let serverMsg = `HTTP ${response.status} khi gọi ${params.path}`;
      if (payload && typeof payload === 'object') {
        if ('detail' in payload && (payload as { detail: unknown }).detail) {
          const detailVal = (payload as { detail: unknown }).detail;
          serverMsg =
            typeof detailVal === 'string'
              ? detailVal
              : JSON.stringify(detailVal);
        } else if ('message' in payload && (payload as { message: unknown }).message) {
          serverMsg = String((payload as { message: unknown }).message);
        }
      }

      throw new OgkHttpError({
        message: serverMsg,
        status: response.status,
        mode: params.mode,
        endpoint: url,
        details: payload,
      });
    }

    return payload as T;
  } catch (err) {
    if (err instanceof OgkHttpError) throw err;
    const isAbort = err instanceof DOMException && err.name === 'AbortError';
    throw new OgkHttpError({
      message: isAbort
        ? `Hết thời gian chờ (${params.timeoutMs}ms) khi kết nối ${url}`
        : err instanceof Error
        ? err.message
        : `Lỗi mạng khi kết nối ${url}`,
      status: 0,
      mode: params.mode,
      endpoint: url,
      details: err,
    });
  } finally {
    window.clearTimeout(timer);
    if (params.signal) {
      params.signal.removeEventListener('abort', forwardAbort);
    }
  }
}

export interface AgentHttpClientOptions {
  getBaseUrl: () => string;
  getLocalToken: () => string;
  getTimeoutMs: () => number;
  isMockMode: () => boolean;
  mockAdapter: OgkMockAdapter;
}

/**
 * Agent mode HTTP client:
 * Calls http://127.0.0.1:<port> with X-OGK-Local-Token header.
 */
export class AgentHttpClient {
  private readonly opts: AgentHttpClientOptions;

  constructor(opts: AgentHttpClientOptions) {
    this.opts = opts;
  }

  private getAuthHeaders(): Record<string, string> {
    const token = this.opts.getLocalToken();
    return token ? { 'X-OGK-Local-Token': token } : {};
  }

  public request<T>(
    path: string,
    options?: {
      method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
      body?: unknown;
      signal?: AbortSignal;
    }
  ): Promise<T> {
    return performJsonFetch<T>({
      baseUrl: this.opts.getBaseUrl(),
      path,
      method: options?.method ?? 'GET',
      headers: this.getAuthHeaders(),
      body: options?.body,
      timeoutMs: this.opts.getTimeoutMs(),
      mode: 'agent',
      signal: options?.signal,
    });
  }

  public async getStatus(signal?: AbortSignal): Promise<AgentStatusResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getAgentStatus();
    }
    return this.request<AgentStatusResponse>('/api/v1/agent/status', {
      method: 'GET',
      signal,
    });
  }

  public async getState(signal?: AbortSignal): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getSnapshot();
    }
    return this.request<OgkStateSnapshot>('/api/v1/agent/state', {
      method: 'GET',
      signal,
    });
  }

  public async submitRequest(
    payload: SubmitRequestPayload,
    signal?: AbortSignal
  ): Promise<ChildRequest> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.submitChildRequest(payload);
    }
    return this.request<ChildRequest>('/api/v1/agent/requests', {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async dismissRemoteNotice(
    noticeId: string,
    signal?: AbortSignal
  ): Promise<void> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.dismissRemoteNotice();
    }
    await this.request<void>(
      `/api/v1/agent/notices/${encodeURIComponent(noticeId)}/ack`,
      {
        method: 'POST',
        signal,
      }
    );
  }

  public async enroll(
    payload: AgentEnrollPayload,
    signal?: AbortSignal
  ): Promise<AgentEnrollResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.enrollDevice(payload);
    }
    return this.request<AgentEnrollResponse>('/api/v1/agent/enroll', {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async acknowledgeConsent(
    note?: string,
    signal?: AbortSignal
  ): Promise<AgentStatusResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.acknowledgeConsent(note);
    }
    return this.request<AgentStatusResponse>('/api/v1/agent/consent/ack', {
      method: 'POST',
      body: note ? { note } : {},
      signal,
    });
  }

  public async completeTask(
    taskId: string,
    childNote?: string,
    signal?: AbortSignal
  ): Promise<TaskRewardItem> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.completeTask(taskId, childNote);
    }
    return this.request<TaskRewardItem>(
      `/api/v1/agent/tasks/${encodeURIComponent(taskId)}/complete`,
      {
        method: 'POST',
        body: childNote ? { childNote } : {},
        signal,
      }
    );
  }

  public async simulateDemo(
    action: DemoSimulateAction,
    options?: { value?: number | null; category?: AppCategory | null },
    signal?: AbortSignal
  ): Promise<AgentStatusResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.simulateDemo(action, options);
    }
    const res = await this.request<{ status: AgentStatusResponse }>(
      '/api/v1/agent/demo/simulate',
      {
        method: 'POST',
        body: {
          action,
          value: options?.value ?? null,
          category: options?.category ?? null,
        },
        signal,
      }
    );
    return res.status;
  }

  public async acknowledgeBlockPopup(
    popupId: string,
    signal?: AbortSignal
  ): Promise<BlockedProcessPopup[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.acknowledgeBlockedPopup(popupId);
    }
    const res = await this.request<{ blockedPopups: BlockedProcessPopup[] }>(
      `/api/v1/agent/block-popups/${encodeURIComponent(popupId)}/ack`,
      {
        method: 'POST',
        signal,
      }
    );
    return res.blockedPopups;
  }

  public async rescanApps(
    signal?: AbortSignal
  ): Promise<AgentStatusResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.rescanApps();
    }
    const res = await this.request<{ status: AgentStatusResponse }>(
      '/api/v1/agent/apps/rescan',
      {
        method: 'POST',
        signal,
      }
    );
    return res.status;
  }

  public async getDnsStatus(signal?: AbortSignal): Promise<DnsProxyStats> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getDnsStatus();
    }
    return this.request<DnsProxyStats>('/api/v1/agent/dns/status', {
      method: 'GET',
      signal,
    });
  }

  public async testDnsQuery(
    domain: string,
    qtype: 'A' | 'AAAA' | 'CNAME' = 'A',
    signal?: AbortSignal
  ): Promise<DnsTestResult> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.testDnsQuery(domain, qtype);
    }
    return this.request<DnsTestResult>('/api/v1/agent/dns/test', {
      method: 'POST',
      body: { domain, qtype },
      signal,
    });
  }

  public async runDnsBenchmark(
    signal?: AbortSignal
  ): Promise<DnsBenchmarkResult> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.runDnsBenchmark();
    }
    return this.request<DnsBenchmarkResult>('/api/v1/agent/dns/benchmark', {
      method: 'POST',
      signal,
    });
  }

  public async getDomainCatalog(
    signal?: AbortSignal
  ): Promise<DomainCatalogResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getDomainCatalog();
    }
    return this.request<DomainCatalogResponse>('/api/v1/agent/domain-catalog', {
      method: 'GET',
      signal,
    });
  }
}

export interface ParentHttpClientOptions {
  getBaseUrl: () => string;
  getBearerToken: () => string;
  getDeviceId: () => string;
  getTimeoutMs: () => number;
  isMockMode: () => boolean;
  mockAdapter: OgkMockAdapter;
}

/**
 * Parent mode HTTPS client:
 * Calls HTTPS OGK-Server with Authorization: Bearer <token> header.
 */
export class ParentHttpClient {
  private readonly opts: ParentHttpClientOptions;

  constructor(opts: ParentHttpClientOptions) {
    this.opts = opts;
  }

  private getAuthHeaders(): Record<string, string> {
    const token = this.opts.getBearerToken();
    return token ? { Authorization: `Bearer ${token}` } : {};
  }

  public request<T>(
    path: string,
    options?: {
      method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
      body?: unknown;
      signal?: AbortSignal;
    }
  ): Promise<T> {
    return performJsonFetch<T>({
      baseUrl: this.opts.getBaseUrl(),
      path,
      method: options?.method ?? 'GET',
      headers: this.getAuthHeaders(),
      body: options?.body,
      timeoutMs: this.opts.getTimeoutMs(),
      mode: 'parent',
      signal: options?.signal,
    });
  }

  public async listChildren(
    signal?: AbortSignal
  ): Promise<ChildProfileItem[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.listChildren();
    }
    return this.request<ChildProfileItem[]>('/api/v1/children', {
      method: 'GET',
      signal,
    });
  }

  public async createChild(
    payload: CreateChildProfilePayload,
    signal?: AbortSignal
  ): Promise<ChildProfileItem> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.createChild(payload);
    }
    return this.request<ChildProfileItem>('/api/v1/children', {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async updateChild(
    childId: string,
    payload: UpdateChildProfilePayload,
    signal?: AbortSignal
  ): Promise<ChildProfileItem> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateChild(childId, payload);
    }
    return this.request<ChildProfileItem>(
      `/api/v1/children/${encodeURIComponent(childId)}`,
      {
        method: 'PATCH',
        body: payload,
        signal,
      }
    );
  }

  public async deleteChild(
    childId: string,
    signal?: AbortSignal
  ): Promise<DeleteChildProfileResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.deleteChild(childId);
    }
    return this.request<DeleteChildProfileResponse>(
      `/api/v1/children/${encodeURIComponent(childId)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  }

  public async wipeChildData(
    childId: string,
    signal?: AbortSignal
  ): Promise<WipeChildDataResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.wipeChildData(childId);
    }
    return this.request<WipeChildDataResponse>(
      `/api/v1/children/${encodeURIComponent(childId)}/data`,
      {
        method: 'DELETE',
        signal,
      }
    );
  }

  public async revokeDevice(
    deviceId: string,
    signal?: AbortSignal
  ): Promise<{ ok: boolean; deviceId: string; revoked: boolean }> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.revokeDevice(deviceId);
    }
    return this.request<{ ok: boolean; deviceId: string; revoked: boolean }>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  }

  public async listDevices(
    signal?: AbortSignal
  ): Promise<ParentDeviceSummary[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.listDevices();
    }
    return this.request<ParentDeviceSummary[]>('/api/v1/devices', {
      method: 'GET',
      signal,
    });
  }

  public async createEnrollmentCode(
    payload?: {
      deviceName?: string;
      childName?: string;
      childAge?: number;
      childId?: string;
    },
    signal?: AbortSignal
  ): Promise<EnrollmentCodeResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.createEnrollmentCode();
    }
    return this.request<EnrollmentCodeResponse>('/api/v1/enrollment/codes', {
      method: 'POST',
      body: payload ?? {},
      signal,
    });
  }

  public async getEnrollmentCodeStatus(
    code: string,
    signal?: AbortSignal
  ): Promise<EnrollmentCodeStatusResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getEnrollmentCodeStatus(code);
    }
    return this.request<EnrollmentCodeStatusResponse>(
      `/api/v1/enrollment/codes/${encodeURIComponent(code)}`,
      {
        method: 'GET',
        signal,
      }
    );
  }

  private requireDeviceId(endpoint: string): string {
    const id = this.opts.getDeviceId().trim();
    if (!id) {
      throw new OgkHttpError({
        message: 'Chưa có thiết bị máy trẻ nào được ghép đôi với tài khoản Phụ huynh.',
        status: 400,
        mode: 'parent',
        endpoint,
      });
    }
    return encodeURIComponent(id);
  }

  public async getState(signal?: AbortSignal): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getSnapshot();
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/state');
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/state`,
      { method: 'GET', signal }
    );
  }

  public async toggleApp(
    appId: string,
    enabled: boolean,
    options?: {
      category?: AppCategory;
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
      executableNames?: string[];
      sha256Hashes?: string[];
    },
    signal?: AbortSignal
  ): Promise<AppRule[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.toggleApp(appId, enabled, options);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/apps');
    return this.request<AppRule[]>(
      `/api/v1/devices/${deviceId}/apps/${encodeURIComponent(appId)}`,
      {
        method: 'PATCH',
        body: {
          enabled,
          ...(options?.category !== undefined
            ? { category: options.category }
            : {}),
          reason: options?.reason,
          durationLabel: options?.durationLabel,
          durationMinutes: options?.durationMinutes,
          ...(options?.executableNames !== undefined
            ? { executableNames: options.executableNames }
            : {}),
          ...(options?.sha256Hashes !== undefined
            ? { sha256Hashes: options.sha256Hashes }
            : {}),
        },
        signal,
      }
    );
  }

  public async rescanApps(signal?: AbortSignal): Promise<AppRule[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getApps();
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/apps/rescan');
    return this.request<AppRule[]>(
      `/api/v1/devices/${deviceId}/apps/rescan`,
      {
        method: 'POST',
        signal,
      }
    );
  }

  public async updateWebPolicy(
    categoryId: string,
    policy: WebPolicy,
    reason?: string,
    signal?: AbortSignal
  ): Promise<WebCategoryRule[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateWebPolicy(categoryId, policy, reason);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/web-categories');
    return this.request<WebCategoryRule[]>(
      `/api/v1/devices/${deviceId}/web-categories/${encodeURIComponent(categoryId)}`,
      {
        method: 'PATCH',
        body: { policy, reason },
        signal,
      }
    );
  }

  public async applyWebCategoryPreset(
    ageTier: AgeTierId,
    signal?: AbortSignal
  ): Promise<WebCategoryRule[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.applyWebCategoryPreset(ageTier);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/web-categories/preset'
    );
    return this.request<WebCategoryRule[]>(
      `/api/v1/devices/${deviceId}/web-categories/preset`,
      {
        method: 'POST',
        body: { ageTier },
        signal,
      }
    );
  }

  public async testDnsQuery(
    domain: string,
    qtype: 'A' | 'AAAA' | 'CNAME' = 'A',
    signal?: AbortSignal
  ): Promise<DnsTestResult> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.testDnsQuery(domain, qtype);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/dns/test');
    return this.request<DnsTestResult>(
      `/api/v1/devices/${deviceId}/dns/test`,
      {
        method: 'POST',
        body: { domain, qtype },
        signal,
      }
    );
  }

  public async runDnsBenchmark(
    signal?: AbortSignal
  ): Promise<DnsBenchmarkResult> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.runDnsBenchmark();
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/dns/benchmark'
    );
    return this.request<DnsBenchmarkResult>(
      `/api/v1/devices/${deviceId}/dns/benchmark`,
      {
        method: 'POST',
        signal,
      }
    );
  }

  public async getDomainCatalog(
    signal?: AbortSignal
  ): Promise<DomainCatalogResponse> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getDomainCatalog();
    }
    const rawId = this.opts.getDeviceId().trim();
    if (rawId) {
      return this.request<DomainCatalogResponse>(
        `/api/v1/devices/${encodeURIComponent(rawId)}/domain-catalog`,
        { method: 'GET', signal }
      );
    }
    return this.request<DomainCatalogResponse>('/api/v1/domain-catalog', {
      method: 'GET',
      signal,
    });
  }

  public async addDomainCatalogEntry(
    payload: UpsertDomainCatalogEntryPayload,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.addDomainCatalogEntry(payload);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/domain-catalog/entries'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/domain-catalog/entries`,
      {
        method: 'POST',
        body: payload,
        signal,
      }
    );
  }

  public async updateDomainCatalogEntry(
    payload: UpsertDomainCatalogEntryPayload,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateDomainCatalogEntry(payload);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/domain-catalog/entries'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/domain-catalog/entries`,
      {
        method: 'PATCH',
        body: payload,
        signal,
      }
    );
  }

  public async deleteDomainCatalogEntry(
    domain: string,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.deleteDomainCatalogEntry(domain);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/domain-catalog/entries'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/domain-catalog/entries?domain=${encodeURIComponent(
        domain
      )}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  }

  public async resetDomainCatalog(
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.resetDomainCatalog();
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/domain-catalog/reset'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/domain-catalog/reset`,
      {
        method: 'POST',
        signal,
      }
    );
  }

  public async getBenchmarkDataset(
    signal?: AbortSignal
  ): Promise<BenchmarkDatasetConfig> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getBenchmarkDataset();
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/dns/benchmark-dataset'
    );
    return this.request<BenchmarkDatasetConfig>(
      `/api/v1/devices/${deviceId}/dns/benchmark-dataset`,
      {
        method: 'GET',
        signal,
      }
    );
  }

  public async updateBenchmarkDataset(
    payload: UpdateBenchmarkDatasetPayload,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateBenchmarkDataset(payload);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/dns/benchmark-dataset'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/dns/benchmark-dataset`,
      {
        method: 'PUT',
        body: payload,
        signal,
      }
    );
  }

  public async toggleSafeSearch(
    enabled: boolean,
    signal?: AbortSignal
  ): Promise<boolean> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.toggleSafeSearch();
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/safesearch');
    const res = await this.request<{ safeSearchEnabled: boolean }>(
      `/api/v1/devices/${deviceId}/safesearch`,
      {
        method: 'PATCH',
        body: { enabled },
        signal,
      }
    );
    return res.safeSearchEnabled;
  }

  public async resolveRequest(
    requestId: string,
    decision: 'approved' | 'rejected',
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.resolveRequest(requestId, decision);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/requests');
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/requests/${encodeURIComponent(requestId)}`,
      {
        method: 'POST',
        body: { decision },
        signal,
      }
    );
  }

  public async sendRemoteCommand(
    type: RemoteCommandNotice['type'],
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
    },
    signal?: AbortSignal
  ): Promise<RemoteCommandNotice> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.sendRemoteCommand(type, options);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/remote-commands');
    return this.request<RemoteCommandNotice>(
      `/api/v1/devices/${deviceId}/remote-commands`,
      {
        method: 'POST',
        body: {
          type,
          reason: options?.reason,
          durationLabel: options?.durationLabel,
          durationMinutes: options?.durationMinutes,
        },
        signal,
      }
    );
  }

  public async selectAgeTier(
    tierOrPayload: AgeTierId | UpdateAgeProfilePayload,
    note?: string,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    const payload: UpdateAgeProfilePayload =
      typeof tierOrPayload === 'string'
        ? { ageTier: tierOrPayload, ...(note ? { note } : {}) }
        : tierOrPayload;
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.selectAgeTier(payload, note);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/age-profile');
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/age-profile`,
      {
        method: 'PUT',
        body: payload,
        signal,
      }
    );
  }

  public async updateDeviceProfile(
    payload: UpdateDeviceProfilePayload,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateDeviceProfile(payload);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/profile');
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/profile`,
      {
        method: 'PATCH',
        body: payload,
        signal,
      }
    );
  }

  public async getAuditLogs(signal?: AbortSignal): Promise<AuditLogEntry[]> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getAuditLogs();
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/audit-logs');
    return this.request<AuditLogEntry[]>(
      `/api/v1/devices/${deviceId}/audit-logs`,
      { method: 'GET', signal }
    );
  }

  public async updateScheduleMatrix(
    scheduleMatrix: boolean[][],
    note?: string,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateScheduleMatrix(scheduleMatrix, note);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/schedule-matrix'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/schedule-matrix`,
      {
        method: 'PUT',
        body: { scheduleMatrix, note },
        signal,
      }
    );
  }

  public async updateCategoryBudgets(
    budgets: CategoryBudgetInput[],
    note?: string,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.updateCategoryBudgets(budgets, note);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/category-budgets'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/category-budgets`,
      {
        method: 'PUT',
        body: { budgets, note },
        signal,
      }
    );
  }

  public async createTask(
    payload: CreateTaskRewardPayload,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.createTask(payload);
    }
    const deviceId = this.requireDeviceId('/api/v1/devices/{deviceId}/tasks');
    return this.request<OgkStateSnapshot>(`/api/v1/devices/${deviceId}/tasks`, {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async reviewTask(
    taskId: string,
    decision: 'approved' | 'rejected',
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.reviewTask(taskId, decision);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/tasks/{taskId}/review'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/tasks/${encodeURIComponent(taskId)}/review`,
      {
        method: 'PATCH',
        body: { decision },
        signal,
      }
    );
  }

  public async deleteTask(
    taskId: string,
    signal?: AbortSignal
  ): Promise<OgkStateSnapshot> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.deleteTask(taskId);
    }
    const deviceId = this.requireDeviceId(
      '/api/v1/devices/{deviceId}/tasks/{taskId}'
    );
    return this.request<OgkStateSnapshot>(
      `/api/v1/devices/${deviceId}/tasks/${encodeURIComponent(taskId)}`,
      {
        method: 'DELETE',
        signal,
      }
    );
  }

  public async login(
    credentials: { username: string; password: string; totpCode?: string },
    signal?: AbortSignal
  ): Promise<ParentLoginResult> {
    if (this.opts.isMockMode()) {
      return {
        token: `mock-jwt.${btoa(credentials.username || 'parent')}.demo`,
        requiresTotp: false,
        totpEnabled: false,
        username: credentials.username || 'parent',
      };
    }
    const res = await this.request<{
      token?: string;
      accessToken?: string;
      jwt?: string;
      requiresTotp?: boolean;
      challengeToken?: string | null;
      totpEnabled?: boolean;
      username?: string;
      role?: 'parent' | 'child-view' | 'admin';
      childId?: string | null;
      csrfToken?: string;
    }>('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: credentials.username,
        username: credentials.username,
        password: credentials.password,
        ...(credentials.totpCode ? { totpCode: credentials.totpCode } : {}),
      },
      signal,
    });
    if (res.requiresTotp && res.challengeToken) {
      return {
        token: '',
        requiresTotp: true,
        challengeToken: res.challengeToken,
        totpEnabled: true,
        username: res.username ?? credentials.username,
        role: res.role,
        childId: res.childId ?? null,
      };
    }
    const token = res.token ?? res.accessToken ?? res.jwt ?? '';
    if (!token) {
      throw new OgkHttpError({
        message: 'Server không trả về phiên đăng nhập hợp lệ.',
        status: 500,
        mode: 'parent',
        endpoint: '/api/v1/auth/login',
        details: res,
      });
    }
    if (res.csrfToken) {
      memoryCsrfToken = res.csrfToken;
    }
    return {
      token,
      requiresTotp: false,
      totpEnabled: Boolean(res.totpEnabled),
      username: res.username ?? credentials.username,
      role: res.role,
      childId: res.childId ?? null,
      csrfToken: res.csrfToken,
    };
  }

  public async verifyTotpLogin(
    payload: { challengeToken: string; code: string },
    signal?: AbortSignal
  ): Promise<ParentLoginResult> {
    if (this.opts.isMockMode()) {
      return {
        token: 'mock-jwt.totp.demo',
        requiresTotp: false,
        totpEnabled: true,
        username: 'phuhuynh@ogk.local',
      };
    }
    const res = await this.request<{
      token?: string;
      accessToken?: string;
      totpEnabled?: boolean;
      username?: string;
      role?: 'parent' | 'child-view' | 'admin';
      childId?: string | null;
      csrfToken?: string;
    }>('/api/v1/auth/login/totp', {
      method: 'POST',
      body: payload,
      signal,
    });
    const token = res.token ?? res.accessToken ?? '';
    if (!token) {
      throw new OgkHttpError({
        message: 'Server không trả về token sau khi xác thực TOTP.',
        status: 500,
        mode: 'parent',
        endpoint: '/api/v1/auth/login/totp',
        details: res,
      });
    }
    if (res.csrfToken) {
      memoryCsrfToken = res.csrfToken;
    }
    return {
      token,
      requiresTotp: false,
      totpEnabled: Boolean(res.totpEnabled ?? true),
      username: res.username ?? '',
      role: res.role,
      childId: res.childId ?? null,
      csrfToken: res.csrfToken,
    };
  }

  public async logout(signal?: AbortSignal): Promise<{ ok: boolean }> {
    if (this.opts.isMockMode()) {
      memoryCsrfToken = '';
      return { ok: true };
    }
    try {
      return await this.request<{ ok: boolean }>('/api/v1/auth/logout', {
        method: 'POST',
        signal,
      });
    } finally {
      memoryCsrfToken = '';
    }
  }

  public async getProfile(signal?: AbortSignal): Promise<ParentAuthProfile> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.getParentProfile();
    }
    return this.request<ParentAuthProfile>('/api/v1/auth/me', {
      method: 'GET',
      signal,
    });
  }

  public async setupTotp(signal?: AbortSignal): Promise<TotpSetupBundle> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.setupTotp();
    }
    return this.request<TotpSetupBundle>('/api/v1/auth/totp/setup', {
      method: 'POST',
      signal,
    });
  }

  public async enableTotp(
    code: string,
    signal?: AbortSignal
  ): Promise<ParentAuthProfile> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.enableTotp();
    }
    return this.request<ParentAuthProfile>('/api/v1/auth/totp/enable', {
      method: 'POST',
      body: { code },
      signal,
    });
  }

  public async disableTotp(
    payload: { password: string; code?: string },
    signal?: AbortSignal
  ): Promise<ParentAuthProfile> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.disableTotp();
    }
    return this.request<ParentAuthProfile>('/api/v1/auth/totp/disable', {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async changePassword(
    payload: { currentPassword: string; newPassword: string },
    signal?: AbortSignal
  ): Promise<{ ok: boolean }> {
    if (this.opts.isMockMode()) {
      return this.opts.mockAdapter.changePassword();
    }
    return this.request<{ ok: boolean }>('/api/v1/auth/change-password', {
      method: 'POST',
      body: payload,
      signal,
    });
  }

  public async testConnection(signal?: AbortSignal): Promise<{
    latencyMs: number;
    devices: ParentDeviceSummary[];
    snapshot: OgkStateSnapshot | null;
  }> {
    const start = performance.now();
    const devices = await this.listDevices(signal);
    const currentId = this.opts.getDeviceId().trim();
    const hasCurrent = Boolean(
      currentId && devices.some((d) => d.deviceId === currentId)
    );
    let snapshot: OgkStateSnapshot | null = null;
    if (this.opts.isMockMode() || hasCurrent) {
      snapshot = await this.getState(signal);
    } else if (devices.length > 0) {
      const encoded = encodeURIComponent(devices[0].deviceId);
      snapshot = await this.request<OgkStateSnapshot>(
        `/api/v1/devices/${encoded}/state`,
        { method: 'GET', signal }
      );
    }
    const latencyMs = Math.max(1, Math.round(performance.now() - start));
    return { latencyMs, devices, snapshot };
  }
}
