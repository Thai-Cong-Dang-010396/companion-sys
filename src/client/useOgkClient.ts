import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createOgkClient, OgkClient } from './ogkClient';
import type {
  OgkActiveMode,
  OgkResolvedConfig,
  OgkRuntimeConfig,
  OgkServerEvent,
  WebSocketStatus,
} from './types';

export interface UseOgkClientOptions {
  mode: OgkActiveMode;
  initConfig?: OgkRuntimeConfig;
  autoConnectWs?: boolean;
  onServerEvent?: (event: OgkServerEvent) => void;
}

export interface UseOgkClientResult {
  client: OgkClient;
  config: Readonly<OgkResolvedConfig>;
  isMockMode: boolean;
  wsStatus: WebSocketStatus;
  wsAttempt: number;
  wsNextRetryMs: number | null;
  wsError: string | null;
  lastEvent: OgkServerEvent | null;
  updateConfig: (next: OgkRuntimeConfig) => void;
  reconnectWs: () => void;
}

export function useOgkClient(options: UseOgkClientOptions): UseOgkClientResult {
  const { mode, initConfig, autoConnectWs = true, onServerEvent } = options;

  const clientRef = useRef<OgkClient | null>(null);
  if (!clientRef.current) {
    clientRef.current = createOgkClient(initConfig);
  }
  const client = clientRef.current;

  const [config, setConfig] = useState<Readonly<OgkResolvedConfig>>(() =>
    client.getConfig()
  );
  const [wsStatus, setWsStatus] = useState<WebSocketStatus>(() =>
    client.ws.getStatus()
  );
  const [wsAttempt, setWsAttempt] = useState<number>(0);
  const [wsNextRetryMs, setWsNextRetryMs] = useState<number | null>(null);
  const [wsError, setWsError] = useState<string | null>(null);
  const [lastEvent, setLastEvent] = useState<OgkServerEvent | null>(null);

  const onServerEventRef = useRef(onServerEvent);
  onServerEventRef.current = onServerEvent;

  // Subscribe to WebSocket status & server events
  useEffect(() => {
    const unsubStatus = client.ws.onStatusChange((info) => {
      setWsStatus(info.status);
      setWsAttempt(info.attempt);
      setWsNextRetryMs(info.nextRetryMs);
      setWsError(info.error ?? null);
    });

    const unsubEvent = client.ws.onEvent((event) => {
      setLastEvent(event);
      onServerEventRef.current?.(event);
    });

    return () => {
      unsubStatus();
      unsubEvent();
    };
  }, [client]);

  // Connect WebSocket automatically when in parent mode and authenticated
  useEffect(() => {
    if (mode === 'parent' && autoConnectWs) {
      client.ws.connect();
      return () => {
        client.ws.disconnect();
      };
    }
    client.ws.disconnect();
  }, [client, mode, autoConnectWs]);

  const updateConfig = useCallback(
    (next: OgkRuntimeConfig) => {
      const updated = client.updateConfig(next);
      setConfig({ ...updated });
    },
    [client]
  );

  const reconnectWs = useCallback(() => {
    client.ws.reconnectNow();
  }, [client]);

  return useMemo(
    () => ({
      client,
      config,
      isMockMode: config.useMock,
      wsStatus,
      wsAttempt,
      wsNextRetryMs,
      wsError,
      lastEvent,
      updateConfig,
      reconnectWs,
    }),
    [
      client,
      config,
      wsStatus,
      wsAttempt,
      wsNextRetryMs,
      wsError,
      lastEvent,
      updateConfig,
      reconnectWs,
    ]
  );
}
