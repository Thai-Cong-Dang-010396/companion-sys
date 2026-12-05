import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  LogIn,
  Radio,
  RefreshCw,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  OgkClient,
  OgkHttpError,
  OgkResolvedConfig,
  OgkRuntimeConfig,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
  WebSocketStatus,
} from '../client';

interface ParentConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
  client: OgkClient;
  config: Readonly<OgkResolvedConfig>;
  wsStatus: WebSocketStatus;
  wsAttempt: number;
  wsError: string | null;
  onApplyConfig: (next: OgkRuntimeConfig) => void;
  onReconnectWs: () => void;
  onStateSynced?: (
    snapshot: OgkStateSnapshot | null,
    devices: ParentDeviceSummary[],
    profile?: ParentAuthProfile | null
  ) => void;
}

const MIN_PASSWORD_LENGTH = 10;

export function ParentConfigModal({
  isOpen,
  onClose,
  client,
  config,
  wsStatus,
  wsAttempt,
  wsError,
  onApplyConfig,
  onReconnectWs,
  onStateSynced,
}: ParentConfigModalProps) {
  const [modeTab, setModeTab] = useState<'connection' | 'reauth'>('connection');

  const [serverUrl, setServerUrl] = useState(config.serverUrl);
  const [wsUrl, setWsUrl] = useState(config.wsUrl);
  const [deviceId, setDeviceId] = useState(config.deviceId);
  const [useMock, setUseMock] = useState(config.useMock);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');

  const [testState, setTestState] = useState<
    'idle' | 'testing' | 'success' | 'error'
  >('idle');
  const [testMessage, setTestMessage] = useState<string | null>(null);
  const [loginLoading, setLoginLoading] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    setServerUrl(config.serverUrl);
    setWsUrl(config.wsUrl);
    setDeviceId(config.deviceId);
    setUseMock(config.useMock);
    setChallengeToken(null);
    setTotpCode('');
    setTestState('idle');
    setTestMessage(null);
  }, [isOpen, config]);

  if (!isOpen) return null;

  const applyFormToClient = (
    overrideToken?: string,
    overrideMock?: boolean,
    overrideDeviceId?: string
  ) => {
    const nextConfig: OgkRuntimeConfig = {
      serverUrl: serverUrl.trim(),
      wsUrl: wsUrl.trim(),
      ...(overrideToken !== undefined ? { parentToken: overrideToken } : {}),
      deviceId: (overrideDeviceId ?? deviceId).trim(),
      useMock: overrideMock ?? useMock,
    };
    onApplyConfig(nextConfig);
    return nextConfig;
  };

  const syncAfterTest = (
    devices: ParentDeviceSummary[],
    snapshot: OgkStateSnapshot | null,
    overrideToken?: string,
    profile?: ParentAuthProfile | null
  ) => {
    const currentId = deviceId.trim();
    const resolvedDeviceId = useMock
      ? currentId || 'pc-phong-hoc'
      : currentId && devices.some((d) => d.deviceId === currentId)
      ? currentId
      : devices[0]?.deviceId ?? '';
    setDeviceId(resolvedDeviceId);
    applyFormToClient(overrideToken, undefined, resolvedDeviceId);
    onStateSynced?.(snapshot, devices, profile);
  };

  const completeReauth = async (
    token: string,
    fallbackUsername: string,
    totpEnabled: boolean
  ) => {
    applyFormToClient(token);
    onReconnectWs();

    const [{ latencyMs, devices, snapshot }, profile] = await Promise.all([
      client.parent.testConnection(),
      client.parent.getProfile().catch(
        (): ParentAuthProfile => ({
          id: 'parent-1',
          username: fallbackUsername,
          fullName: 'Phụ huynh',
          totpEnabled,
        })
      ),
    ]);

    syncAfterTest(devices, snapshot, token, profile);
    setTestState('success');
    setTestMessage(
      !useMock && devices.length === 0
        ? `Đăng nhập thành công (${latencyMs}ms)! Chưa có máy trẻ nào được ghép đôi.`
        : `Đăng nhập thành công! Kết nối OGK-Server ổn định (${latencyMs}ms).`
    );
    setPassword('');
    setChallengeToken(null);
    setTotpCode('');
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!useMock && !serverUrl.trim()) {
      setTestState('error');
      setTestMessage('Vui lòng nhập URL HTTPS của OGK-Server trước khi đăng nhập.');
      return;
    }

    if (challengeToken) {
      const cleaned = totpCode.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(cleaned)) {
        setTestState('error');
        setTestMessage('Vui lòng nhập đúng mã TOTP gồm 6 chữ số.');
        return;
      }
      setLoginLoading(true);
      setTestState('testing');
      setTestMessage(null);
      try {
        const res = await client.parent.verifyTotpLogin({
          challengeToken,
          code: cleaned,
        });
        await completeReauth(res.token, res.username || username.trim(), true);
      } catch (err) {
        if (err instanceof OgkHttpError && (err.status === 403 || err.status === 423)) {
          setChallengeToken(null);
        }
        setTestState('error');
        setTestMessage(err instanceof Error ? err.message : 'Xác thực TOTP thất bại.');
      } finally {
        setLoginLoading(false);
      }
      return;
    }

    if (!username.trim() || !password) {
      setTestState('error');
      setTestMessage('Vui lòng nhập đầy đủ tài khoản và mật khẩu.');
      return;
    }
    if (!useMock && password.length < MIN_PASSWORD_LENGTH) {
      setTestState('error');
      setTestMessage(
        `Mật khẩu phụ huynh phải có tối thiểu ${MIN_PASSWORD_LENGTH} ký tự.`
      );
      return;
    }

    setLoginLoading(true);
    setTestState('testing');
    setTestMessage(null);

    try {
      applyFormToClient();
      const res = await client.parent.login({
        username: username.trim(),
        password,
      });

      if (res.requiresTotp && res.challengeToken) {
        setChallengeToken(res.challengeToken);
        setTotpCode('');
        setPassword('');
        setTestState('idle');
        setTestMessage(null);
        return;
      }

      await completeReauth(
        res.token,
        res.username || username.trim(),
        res.totpEnabled
      );
    } catch (err) {
      setTestState('error');
      if (err instanceof OgkHttpError) {
        setTestMessage(err.message);
      } else {
        setTestMessage(
          err instanceof Error ? err.message : 'Lỗi đăng nhập OGK-Server.'
        );
      }
    } finally {
      setLoginLoading(false);
    }
  };

  const handleSaveAndTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!useMock && !serverUrl.trim()) {
      setTestState('error');
      setTestMessage(
        'Vui lòng nhập URL HTTPS của OGK-Server (hoặc bật chế độ Mock).'
      );
      return;
    }

    setTestState('testing');
    setTestMessage(null);

    applyFormToClient();
    onReconnectWs();

    try {
      const [{ latencyMs, devices, snapshot }, profile] = await Promise.all([
        client.parent.testConnection(),
        client.parent.getProfile().catch(() => null),
      ]);
      syncAfterTest(devices, snapshot, undefined, profile);
      setTestState('success');
      setTestMessage(
        useMock
          ? `Đang chạy ở chế độ Mock (${latencyMs}ms). Dữ liệu đồng bộ cục bộ sẵn sàng.`
          : devices.length === 0
          ? `Kết nối OGK-Server thành công (${latencyMs}ms) — chưa có máy trẻ nào được ghép đôi.`
          : `Kết nối HTTPS tới OGK-Server thành công (${latencyMs}ms)!`
      );
    } catch (err) {
      setTestState('error');
      if (err instanceof OgkHttpError) {
        if (err.status === 401 || err.status === 403) {
          setTestMessage(
            'Phiên đăng nhập chưa hợp lệ hoặc đã hết hạn. Hãy chuyển sang tab “Đăng nhập lại”.'
          );
        } else {
          setTestMessage(err.message);
        }
      } else {
        setTestMessage(
          err instanceof Error
            ? err.message
            : 'Không thể kết nối tới OGK-Server.'
        );
      }
    }
  };

  const wsBadgeStyle =
    wsStatus === 'connected'
      ? 'bg-[#D1FAE5] text-[#065F46]'
      : wsStatus === 'reconnecting' || wsStatus === 'connecting'
      ? 'bg-[#FEF3C7] text-[#B45309]'
      : 'bg-[#FFE4E6] text-[#BE123C]';

  const wsLabel =
    wsStatus === 'connected'
      ? 'WebSocket: Đã kết nối'
      : wsStatus === 'connecting'
      ? 'WebSocket: Đang kết nối...'
      : wsStatus === 'reconnecting'
      ? `WebSocket: Đang thử lại (lần ${wsAttempt})`
      : wsStatus === 'error'
      ? 'WebSocket: Lỗi cấu hình'
      : 'WebSocket: Ngắt kết nối';

  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Cấu hình kết nối OGK-Server"
    >
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-2xl w-full max-w-xl overflow-hidden max-h-[92vh] flex flex-col">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#EEF3F6] flex items-center justify-between gap-3 bg-[#F8FAFC]">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#0F766E] text-white flex items-center justify-center shrink-0">
              <Server className="w-4 h-4" />
            </div>
            <div>
              <h3 className="font-display font-bold text-[16.5px] text-[#102A43]">
                Cấu hình &amp; Test kết nối OGK-Server
              </h3>
              <p className="text-[12px] text-[#64748B]">
                Chế độ Phụ huynh · HTTPS + Phiên đăng nhập trong bộ nhớ + WebSocket
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[#E2E8F0]/60 text-[#64748B] cursor-pointer"
            aria-label="Đóng hộp thoại cấu hình"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-6 space-y-5 overflow-y-auto">
          {/* Mock Mode Toggle */}
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-4 py-3 flex items-center justify-between gap-4">
            <div>
              <div className="font-semibold text-[13.5px] text-[#102A43]">
                Chế độ Fallback Mock (VITE_USE_MOCK)
              </div>
              <div className="text-[12px] text-[#64748B]">
                Tắt để gọi trực tiếp HTTPS &amp; WSS tới OGK-Server thật
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={useMock}
              aria-label="Bật hoặc tắt chế độ Mock"
              onClick={() => setUseMock((v) => !v)}
              className={`relative w-11 h-6 rounded-full transition-colors cursor-pointer shrink-0 ${
                useMock ? 'bg-[#0F766E]' : 'bg-[#CBD5E1]'
              }`}
            >
              <span
                className={`absolute top-0.5 left-0.5 w-5 h-5 rounded-full bg-white shadow-xs transition-transform ${
                  useMock ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
          </div>

          {/* Mode Switcher (no static JWT input tab) */}
          <div className="flex p-1 rounded-xl bg-[#F1F5F9] border border-[#E2E8F0]">
            <button
              type="button"
              onClick={() => {
                setModeTab('connection');
                setTestState('idle');
                setTestMessage(null);
              }}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-[13px] font-semibold transition-colors cursor-pointer ${
                modeTab === 'connection'
                  ? 'bg-white text-[#102A43] shadow-2xs'
                  : 'text-[#64748B] hover:text-[#102A43]'
              }`}
            >
              <Server className="w-3.5 h-3.5" />
              <span>Máy chủ &amp; Thiết bị</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setModeTab('reauth');
                setTestState('idle');
                setTestMessage(null);
              }}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-[13px] font-semibold transition-colors cursor-pointer ${
                modeTab === 'reauth'
                  ? 'bg-white text-[#102A43] shadow-2xs'
                  : 'text-[#64748B] hover:text-[#102A43]'
              }`}
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Đăng nhập lại</span>
            </button>
          </div>

          <form
            onSubmit={modeTab === 'connection' ? handleSaveAndTest : handleLoginSubmit}
            className="space-y-4"
          >
            <div>
              <label
                htmlFor="ogk-server-url"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                URL OGK-Server (HTTPS)
              </label>
              <input
                id="ogk-server-url"
                type="text"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="https://127.0.0.1:8443"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div>
                <label
                  htmlFor="ogk-device-id"
                  className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                >
                  Device ID
                </label>
                <input
                  id="ogk-device-id"
                  type="text"
                  value={deviceId}
                  onChange={(e) => setDeviceId(e.target.value)}
                  placeholder="Tự chọn sau khi ghép đôi"
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                />
              </div>
              <div>
                <label
                  htmlFor="ogk-ws-url"
                  className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                >
                  WebSocket URL (tùy chọn)
                </label>
                <input
                  id="ogk-ws-url"
                  type="text"
                  value={wsUrl}
                  onChange={(e) => setWsUrl(e.target.value)}
                  placeholder="Tự suy từ HTTPS /ws"
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                />
              </div>
            </div>

            {modeTab === 'reauth' && (
              challengeToken ? (
                <div>
                  <label
                    htmlFor="ogk-modal-totp"
                    className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                  >
                    Mã TOTP 2FA (6 chữ số)
                  </label>
                  <input
                    id="ogk-modal-totp"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) =>
                      setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                    placeholder="123456"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-center text-[18px] tracking-[0.35em] font-bold text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div>
                    <label
                      htmlFor="ogk-login-user"
                      className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                    >
                      Email / Tài khoản phụ huynh
                    </label>
                    <input
                      id="ogk-login-user"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="phuhuynh@ogk.local"
                      className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="ogk-login-pass"
                      className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                    >
                      Mật khẩu (tối thiểu 10 ký tự)
                    </label>
                    <input
                      id="ogk-login-pass"
                      type="password"
                      minLength={MIN_PASSWORD_LENGTH}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••••"
                      className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                    />
                  </div>
                </div>
              )
            )}

            {/* Live WebSocket Status Strip */}
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <Radio className="w-4 h-4 text-[#0F766E] shrink-0" />
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold ${wsBadgeStyle}`}
                >
                  {wsLabel}
                </span>
                {wsError && wsStatus !== 'connected' && (
                  <span className="text-[11.5px] text-[#64748B] truncate max-w-[200px]">
                    {wsError}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  applyFormToClient();
                  onReconnectWs();
                }}
                className="inline-flex items-center gap-1 text-[12px] font-semibold text-[#0F766E] hover:underline cursor-pointer"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Kết nối lại WS</span>
              </button>
            </div>

            {testState === 'success' && testMessage && (
              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-3 flex items-start gap-2.5 text-[13px] font-medium text-[#065F46]">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{testMessage}</span>
              </div>
            )}
            {testState === 'error' && testMessage && (
              <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3 flex items-start gap-2.5 text-[13px] font-medium text-[#BE123C]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{testMessage}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-[#EEF3F6]">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] hover:bg-[#F8FAFC] cursor-pointer"
              >
                Đóng
              </button>
              <button
                type="submit"
                disabled={testState === 'testing' || loginLoading}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
              >
                {(testState === 'testing' || loginLoading) ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldCheck className="w-4 h-4" />
                )}
                <span>
                  {modeTab === 'reauth'
                    ? loginLoading
                      ? 'Đang xác thực...'
                      : challengeToken
                      ? 'Xác nhận 2FA & Test'
                      : 'Đăng nhập & Test kết nối'
                    : testState === 'testing'
                    ? 'Đang kiểm tra...'
                    : 'Lưu & Test kết nối'}
                </span>
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
