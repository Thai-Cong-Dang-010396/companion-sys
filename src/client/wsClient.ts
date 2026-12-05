import type { OgkServerEvent, WebSocketStatus } from './types';

export interface BackoffOptions {
  initialDelayMs?: number;
  maxDelayMs?: number;
  multiplier?: number;
  jitterRatio?: number;
  maxRetries?: number;
}

export interface ParentWsManagerOptions {
  wsUrl: string;
  getToken: () => string;
  deviceId?: string;
  useMock?: boolean;
  backoff?: BackoffOptions;
  heartbeatIntervalMs?: number;
}

type WsEventListener = (event: OgkServerEvent) => void;
type WsStatusListener = (info: {
  status: WebSocketStatus;
  attempt: number;
  nextRetryMs: number | null;
  error?: string;
}) => void;

export class ParentWebSocketManager {
  private wsUrl: string;
  private getToken: () => string;
  private deviceId: string;
  private useMock: boolean;

  private readonly initialDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly multiplier: number;
  private readonly jitterRatio: number;
  private readonly maxRetries: number;
  private readonly heartbeatIntervalMs: number;

  private socket: WebSocket | null = null;
  private reconnectTimer: number | null = null;
  private heartbeatTimer: number | null = null;
  private outboundQueue: string[] = [];

  private status: WebSocketStatus = 'idle';
  private attempt = 0;
  private intentionallyClosed = false;

  private eventListeners = new Set<WsEventListener>();
  private specificListeners = new Map<
    OgkServerEvent['type'],
    Set<WsEventListener>
  >();
  private statusListeners = new Set<WsStatusListener>();

  constructor(options: ParentWsManagerOptions) {
    this.wsUrl = options.wsUrl;
    this.getToken = options.getToken;
    this.deviceId = options.deviceId ?? '';
    this.useMock = Boolean(options.useMock);

    this.initialDelayMs = options.backoff?.initialDelayMs ?? 1000;
    this.maxDelayMs = options.backoff?.maxDelayMs ?? 30000;
    this.multiplier = options.backoff?.multiplier ?? 1.8;
    this.jitterRatio = options.backoff?.jitterRatio ?? 0.25;
    this.maxRetries = options.backoff?.maxRetries ?? Infinity;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 25000;
  }

  public updateConfig(next: {
    wsUrl?: string;
    getToken?: () => string;
    deviceId?: string;
    useMock?: boolean;
  }): void {
    const urlChanged = next.wsUrl !== undefined && next.wsUrl !== this.wsUrl;
    const mockChanged =
      next.useMock !== undefined && next.useMock !== this.useMock;
    const deviceChanged =
      next.deviceId !== undefined && next.deviceId !== this.deviceId;

    if (next.wsUrl !== undefined) this.wsUrl = next.wsUrl;
    if (next.getToken !== undefined) this.getToken = next.getToken;
    if (next.deviceId !== undefined) this.deviceId = next.deviceId;
    if (next.useMock !== undefined) this.useMock = next.useMock;

    if ((urlChanged || mockChanged) && this.status !== 'idle' && !this.intentionallyClosed) {
      this.disconnect();
      this.connect();
    } else if (deviceChanged && !this.intentionallyClosed) {
      if (this.socket && this.socket.readyState === WebSocket.OPEN) {
        const token = this.getToken();
        this.sendRaw(
          JSON.stringify({
            type: 'auth:subscribe',
            payload: {
              token: token || undefined,
              deviceId: this.deviceId,
            },
          })
        );
      } else if (this.status !== 'idle') {
        this.reconnectNow();
      }
    }
  }

  public getStatus(): WebSocketStatus {
    return this.status;
  }

  public getAttempt(): number {
    return this.attempt;
  }

  public onEvent(listener: WsEventListener): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  public on<T extends OgkServerEvent['type']>(
    type: T,
    listener: (event: Extract<OgkServerEvent, { type: T }>) => void
  ): () => void {
    const wrapped = listener as WsEventListener;
    let bucket = this.specificListeners.get(type);
    if (!bucket) {
      bucket = new Set();
      this.specificListeners.set(type, bucket);
    }
    bucket.add(wrapped);
    return () => {
      bucket?.delete(wrapped);
    };
  }

  public onStatusChange(listener: WsStatusListener): () => void {
    this.statusListeners.add(listener);
    listener({
      status: this.status,
      attempt: this.attempt,
      nextRetryMs: null,
    });
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  /** Used by mock adapter or tests to dispatch server events to UI listeners */
  public emitLocalEvent(event: OgkServerEvent): void {
    this.dispatchEvent(event);
  }

  public connect(): void {
    this.intentionallyClosed = false;
    this.clearReconnectTimer();

    if (this.useMock) {
      this.attempt = 0;
      this.setStatus('connected', null);
      return;
    }

    if (!this.wsUrl) {
      this.setStatus(
        'error',
        null,
        'Chưa cấu hình OGK-Server WebSocket URL (VITE_OGK_SERVER_URL).'
      );
      return;
    }

    if (
      this.socket &&
      (this.socket.readyState === WebSocket.OPEN ||
        this.socket.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    const nextStatus: WebSocketStatus =
      this.attempt > 0 ? 'reconnecting' : 'connecting';
    this.setStatus(nextStatus, null);

    try {
      const targetUrl = this.buildAuthenticatedUrl();
      const ws = new WebSocket(targetUrl);
      this.socket = ws;

      ws.onopen = () => {
        this.attempt = 0;
        this.setStatus('connected', null);

        // Send explicit auth & subscribe handshake frame (token never hardcoded)
        const token = this.getToken();
        this.sendRaw(
          JSON.stringify({
            type: 'auth:subscribe',
            payload: {
              token: token || undefined,
              deviceId: this.deviceId,
            },
          })
        );

        this.flushQueue();
        this.startHeartbeat();
      };

      ws.onmessage = (msgEvent) => {
        if (typeof msgEvent.data !== 'string') return;
        try {
          const parsed = JSON.parse(msgEvent.data) as
            | OgkServerEvent
            | { type: 'pong' };
          if (parsed && parsed.type && parsed.type !== 'pong') {
            this.dispatchEvent(parsed as OgkServerEvent);
          }
        } catch {
          // Ignore malformed JSON frames cleanly
        }
      };

      ws.onerror = () => {
        // Error state will be finalized in onclose with backoff
      };

      ws.onclose = (closeEvent) => {
        this.stopHeartbeat();
        this.socket = null;

        if (this.intentionallyClosed) {
          this.setStatus('disconnected', null);
          return;
        }

        const reason = closeEvent.reason || `Mất kết nối WS (${closeEvent.code || 1006})`;
        this.scheduleReconnect(reason);
      };
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Không thể khởi tạo WebSocket.';
      this.scheduleReconnect(message);
    }
  }

  public disconnect(): void {
    this.intentionallyClosed = true;
    this.clearReconnectTimer();
    this.stopHeartbeat();

    if (this.socket) {
      try {
        this.socket.close(1000, 'Client disconnect');
      } catch {
        // ignore close error
      }
      this.socket = null;
    }

    this.attempt = 0;
    this.setStatus('disconnected', null);
  }

  public reconnectNow(): void {
    this.clearReconnectTimer();
    if (this.socket) {
      try {
        this.socket.close(4000, 'Manual reconnect');
      } catch {
        // ignore
      }
      this.socket = null;
    }
    this.attempt = 0;
    this.connect();
  }

  public send(type: string, payload?: unknown): void {
    const serialized = JSON.stringify({ type, payload });
    if (this.useMock) {
      return;
    }
    if (this.socket && this.socket.readyState === WebSocket.OPEN) {
      this.socket.send(serialized);
    } else {
      this.outboundQueue.push(serialized);
    }
  }

  private buildAuthenticatedUrl(): string {
    const url = new URL(this.wsUrl);
    if (this.deviceId) {
      url.searchParams.set('deviceId', this.deviceId);
    }
    return url.toString();
  }

  private sendRaw(frame: string): void {
    if (this.socket && this.socket.readyState === WebSocket.OPEN) {
      this.socket.send(frame);
    }
  }

  private flushQueue(): void {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) return;
    while (this.outboundQueue.length > 0) {
      const frame = this.outboundQueue.shift();
      if (frame) this.socket.send(frame);
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = window.setInterval(() => {
      if (this.socket && this.socket.readyState === WebSocket.OPEN) {
        this.socket.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
      }
    }, this.heartbeatIntervalMs);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      window.clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private scheduleReconnect(errorMessage?: string): void {
    if (this.attempt >= this.maxRetries) {
      this.setStatus('error', null, errorMessage ?? 'Vượt quá số lần thử kết nối lại.');
      return;
    }

    this.attempt += 1;
    const baseDelay = Math.min(
      this.maxDelayMs,
      this.initialDelayMs * Math.pow(this.multiplier, this.attempt - 1)
    );
    const jitter = baseDelay * this.jitterRatio * (Math.random() * 2 - 1);
    const delayMs = Math.max(300, Math.round(baseDelay + jitter));

    this.setStatus('reconnecting', delayMs, errorMessage);

    this.clearReconnectTimer();
    this.reconnectTimer = window.setTimeout(() => {
      this.connect();
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private setStatus(
    status: WebSocketStatus,
    nextRetryMs: number | null,
    error?: string
  ): void {
    this.status = status;
    this.statusListeners.forEach((listener) => {
      listener({
        status,
        attempt: this.attempt,
        nextRetryMs,
        error,
      });
    });
  }

  private dispatchEvent(event: OgkServerEvent): void {
    this.eventListeners.forEach((listener) => listener(event));
    const bucket = this.specificListeners.get(event.type);
    bucket?.forEach((listener) => listener(event));
  }
}
