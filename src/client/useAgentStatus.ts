import { useCallback, useEffect, useRef, useState } from 'react';
import { OgkHttpError } from './httpClient';
import type { OgkClient } from './ogkClient';
import type {
  AgentStatusResponse,
  DemoSimulateAction,
  SubmitRequestPayload,
} from './types';
import type { AppCategory, ChildRequest, TaskRewardItem } from '../types';

export type AgentConnectionState = 'connecting' | 'connected' | 'disconnected';

export interface UseAgentStatusOptions {
  client: OgkClient;
  enabled?: boolean;
  pollIntervalMs?: number;
  configSignature?: string;
}

export interface UseAgentStatusResult {
  status: AgentStatusResponse | null;
  connectionState: AgentConnectionState;
  connectionError: string | null;
  isLoading: boolean;
  lastSyncedAt: string | null;
  refreshStatus: () => Promise<void>;
  submitRequest: (payload: SubmitRequestPayload) => Promise<ChildRequest>;
  dismissNotice: (noticeId: string) => Promise<void>;
  acknowledgeConsent: (note?: string) => Promise<AgentStatusResponse>;
  completeTask: (taskId: string, childNote?: string) => Promise<TaskRewardItem>;
  acknowledgeBlockPopup: (popupId: string) => Promise<void>;
  simulateDemo: (
    action: DemoSimulateAction,
    options?: { value?: number | null; category?: AppCategory | null }
  ) => Promise<AgentStatusResponse>;
}

function formatFriendlyAgentError(err: unknown, agentBaseUrl: string): string {
  if (err instanceof OgkHttpError) {
    if (err.status === 401 || err.status === 403) {
      return `OGK-Agent Service từ chối xác thực (HTTP ${err.status}). Vui lòng kiểm tra lại X-OGK-Local-Token.`;
    }
    if (err.status >= 500) {
      return `OGK-Agent Service đang gặp sự cố nội bộ (HTTP ${err.status}).`;
    }
    if (err.status === 0) {
      return `Chưa kết nối được tới OGK-Agent Service tại ${agentBaseUrl}. Hãy kiểm tra dịch vụ đang chạy trên máy hoặc bật VITE_USE_MOCK=true để dùng thử.`;
    }
    return err.message;
  }
  return `Chưa kết nối được tới OGK-Agent Service tại ${agentBaseUrl}.`;
}

export function useAgentStatus({
  client,
  enabled = true,
  pollIntervalMs = 2000,
  configSignature = '',
}: UseAgentStatusOptions): UseAgentStatusResult {
  const [status, setStatus] = useState<AgentStatusResponse | null>(null);
  const [connectionState, setConnectionState] =
    useState<AgentConnectionState>('connecting');
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const ackedPopupIdsRef = useRef<Set<string>>(new Set());

  const applyAckFilter = useCallback(
    (data: AgentStatusResponse): AgentStatusResponse => {
      if (ackedPopupIdsRef.current.size === 0 || !data.blockedPopups?.length) {
        return data;
      }
      return {
        ...data,
        blockedPopups: data.blockedPopups.map((p) =>
          ackedPopupIdsRef.current.has(p.id) ? { ...p, acknowledged: true } : p
        ),
      };
    },
    []
  );

  const fetchStatus = useCallback(async () => {
    if (!enabled) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const data = await client.agent.getStatus(controller.signal);
      if (controller.signal.aborted) return;
      setStatus(applyAckFilter(data));
      setConnectionState('connected');
      setConnectionError(null);
      setLastSyncedAt(data.syncedAt || new Date().toISOString());
    } catch (err) {
      if (controller.signal.aborted) return;
      setStatus(null);
      setLastSyncedAt(null);
      setConnectionState('disconnected');
      setConnectionError(
        formatFriendlyAgentError(err, client.getConfig().agentBaseUrl)
      );
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  }, [client, enabled, configSignature, applyAckFilter]);

  useEffect(() => {
    if (!enabled) return;

    ackedPopupIdsRef.current.clear();
    setStatus(null);
    setLastSyncedAt(null);
    setConnectionError(null);
    setConnectionState('connecting');
    setIsLoading(true);
    fetchStatus();

    // Periodic polling
    const timer = window.setInterval(() => {
      fetchStatus();
    }, pollIntervalMs);

    // Event-driven refresh on window focus or real-time events
    const handleFocus = () => {
      fetchStatus();
    };
    window.addEventListener('focus', handleFocus);

    const unsubWs = client.ws.onEvent(() => {
      fetchStatus();
    });

    return () => {
      abortRef.current?.abort();
      window.clearInterval(timer);
      window.removeEventListener('focus', handleFocus);
      unsubWs();
    };
  }, [client, enabled, pollIntervalMs, fetchStatus, configSignature]);

  const submitRequest = useCallback(
    async (payload: SubmitRequestPayload): Promise<ChildRequest> => {
      const created = await client.agent.submitRequest(payload);
      await fetchStatus();
      return created;
    },
    [client, fetchStatus]
  );

  const dismissNotice = useCallback(
    async (noticeId: string): Promise<void> => {
      setStatus((prev) => (prev ? { ...prev, remoteNotice: null } : prev));
      await client.agent.dismissRemoteNotice(noticeId);
      await fetchStatus();
    },
    [client, fetchStatus]
  );

  const acknowledgeConsent = useCallback(
    async (note?: string): Promise<AgentStatusResponse> => {
      const updated = applyAckFilter(await client.agent.acknowledgeConsent(note));
      setStatus(updated);
      return updated;
    },
    [client, applyAckFilter]
  );

  const completeTask = useCallback(
    async (taskId: string, childNote?: string): Promise<TaskRewardItem> => {
      const updated = await client.agent.completeTask(taskId, childNote);
      await fetchStatus();
      return updated;
    },
    [client, fetchStatus]
  );

  const acknowledgeBlockPopup = useCallback(
    async (popupId: string): Promise<void> => {
      ackedPopupIdsRef.current.add(popupId);
      abortRef.current?.abort();
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              blockedPopups: (prev.blockedPopups ?? []).map((p) =>
                p.id === popupId ? { ...p, acknowledged: true } : p
              ),
            }
          : prev
      );
      await client.agent.acknowledgeBlockPopup(popupId);
      await fetchStatus();
    },
    [client, fetchStatus]
  );

  const simulateDemo = useCallback(
    async (
      action: DemoSimulateAction,
      options?: { value?: number | null; category?: AppCategory | null }
    ): Promise<AgentStatusResponse> => {
      const updated = applyAckFilter(
        await client.agent.simulateDemo(action, options)
      );
      setStatus(updated);
      return updated;
    },
    [client, applyAckFilter]
  );

  return {
    status,
    connectionState,
    connectionError,
    isLoading,
    lastSyncedAt,
    refreshStatus: fetchStatus,
    submitRequest,
    dismissNotice,
    acknowledgeConsent,
    completeTask,
    acknowledgeBlockPopup,
    simulateDemo,
  };
}
