import type { OgkResolvedConfig, OgkRuntimeConfig } from './types';

function parseBoolean(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0') return false;
  }
  return fallback;
}

function parsePort(value: unknown, fallback = 17890): number {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0 && value <= 65535) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number.parseInt(value.trim(), 10);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
  }
  return fallback;
}

function normalizeHttpsUrl(rawUrl?: string): string {
  if (!rawUrl || !rawUrl.trim()) return '';
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (/^https:\/\//i.test(trimmed)) {
    return trimmed;
  }
  if (/^http:\/\//i.test(trimmed)) {
    // Enforce HTTPS for OGK-Server parent endpoint
    return trimmed.replace(/^http:\/\//i, 'https://');
  }
  return `https://${trimmed}`;
}

function deriveWsUrl(serverHttpsUrl: string, explicitWsUrl?: string): string {
  if (explicitWsUrl && explicitWsUrl.trim()) {
    const trimmed = explicitWsUrl.trim().replace(/\/+$/, '');
    if (/^wss?:\/\//i.test(trimmed)) {
      return trimmed.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    }
    return `wss://${trimmed}`;
  }
  if (!serverHttpsUrl) return '';
  return `${serverHttpsUrl.replace(/^https:\/\//i, 'wss://')}/ws`;
}

function readWindowRuntimeConfig(): OgkRuntimeConfig {
  if (typeof window === 'undefined') return {};
  return window.__OGK_CONFIG__ ?? {};
}

function parseDefaultMode(value: unknown): 'parent' | 'child' | undefined {
  if (typeof value !== 'string') return undefined;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'child' || normalized === 'agent') return 'child';
  if (normalized === 'parent') return 'parent';
  return undefined;
}

function readEnvConfig(): OgkRuntimeConfig {
  const env = (import.meta.env ?? {}) as Record<string, string | undefined>;
  return {
    agentPort: env.VITE_OGK_AGENT_PORT,
    localToken: env.VITE_OGK_LOCAL_TOKEN,
    serverUrl: env.VITE_OGK_SERVER_URL,
    wsUrl: env.VITE_OGK_WS_URL,
    deviceId: env.VITE_OGK_DEVICE_ID,
    useMock: env.VITE_USE_MOCK !== undefined ? parseBoolean(env.VITE_USE_MOCK, false) : undefined,
    timeoutMs: env.VITE_OGK_TIMEOUT_MS ? Number.parseInt(env.VITE_OGK_TIMEOUT_MS, 10) : undefined,
    defaultMode: parseDefaultMode(env.VITE_OGK_DEFAULT_MODE),
  };
}

/**
 * Resolves OGK client configuration with priority:
 * 1. Explicit initConfig parameters
 * 2. Runtime config (window.__OGK_CONFIG__)
 * 3. Vite environment variables (import.meta.env.VITE_*)
 *
 * No real tokens are hardcoded anywhere in source code.
 */
export function resolveOgkConfig(initConfig?: OgkRuntimeConfig): OgkResolvedConfig {
  const envCfg = readEnvConfig();
  const runtimeCfg = readWindowRuntimeConfig();

  const agentPort = parsePort(
    initConfig?.agentPort ?? runtimeCfg.agentPort ?? envCfg.agentPort,
    17890
  );
  const localToken =
    (initConfig?.localToken ?? runtimeCfg.localToken ?? envCfg.localToken ?? '').trim();

  const rawServerUrl =
    initConfig?.serverUrl ?? runtimeCfg.serverUrl ?? envCfg.serverUrl ?? '';
  const serverUrl = normalizeHttpsUrl(rawServerUrl);

  const wsUrl = deriveWsUrl(
    serverUrl,
    initConfig?.wsUrl ?? runtimeCfg.wsUrl ?? envCfg.wsUrl
  );

  const parentToken =
    (initConfig?.parentToken ?? runtimeCfg.parentToken ?? '').trim();

  const deviceId =
    (initConfig?.deviceId ?? runtimeCfg.deviceId ?? envCfg.deviceId ?? '').trim();

  const useMock =
    initConfig?.useMock ??
    runtimeCfg.useMock ??
    envCfg.useMock ??
    false;

  const rawTimeout =
    initConfig?.timeoutMs ?? runtimeCfg.timeoutMs ?? envCfg.timeoutMs;
  const timeoutMs =
    typeof rawTimeout === 'number' && Number.isFinite(rawTimeout) && rawTimeout > 0
      ? rawTimeout
      : 10000;

  const defaultMode =
    parseDefaultMode(initConfig?.defaultMode) ??
    parseDefaultMode(runtimeCfg.defaultMode) ??
    parseDefaultMode(envCfg.defaultMode);

  return {
    agentPort,
    agentBaseUrl: `http://127.0.0.1:${agentPort}`,
    localToken,
    serverUrl,
    wsUrl,
    parentToken,
    deviceId,
    useMock,
    timeoutMs,
    defaultMode,
  };
}
