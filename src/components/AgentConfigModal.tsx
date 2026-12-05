import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Laptop,
  Loader2,
  X,
} from 'lucide-react';
import {
  OgkClient,
  OgkHttpError,
  OgkResolvedConfig,
  OgkRuntimeConfig,
} from '../client';

interface AgentConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
  client: OgkClient;
  config: Readonly<OgkResolvedConfig>;
  onApplyConfig: (next: OgkRuntimeConfig) => void;
}

export function AgentConfigModal({
  isOpen,
  onClose,
  client,
  config,
  onApplyConfig,
}: AgentConfigModalProps) {
  const [deviceId, setDeviceId] = useState(config.deviceId);
  const [agentPort, setAgentPort] = useState(String(config.agentPort));
  const [localToken, setLocalToken] = useState(config.localToken);

  const [testState, setTestState] = useState<
    'idle' | 'testing' | 'success' | 'error'
  >('idle');
  const [testMessage, setTestMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setDeviceId(config.deviceId);
    setAgentPort(String(config.agentPort));
    setLocalToken(config.localToken);
    setTestState('idle');
    setTestMessage(null);
  }, [isOpen, config]);

  if (!isOpen) return null;

  const handleSaveAndTest = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedPort = Number.parseInt(agentPort.trim(), 10);
    const validPort =
      Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535
        ? parsedPort
        : 17890;

    onApplyConfig({
      deviceId: deviceId.trim() || 'pc-phong-hoc',
      agentPort: validPort,
      localToken: localToken.trim(),
    });

    setTestState('testing');
    setTestMessage(null);

    const startedAt = performance.now();
    try {
      const status = await client.agent.getStatus();
      const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));
      setTestState('success');
      setTestMessage(
        config.useMock
          ? `Đã lưu cấu hình thiết bị “${deviceId.trim() || 'pc-phong-hoc'}” (127.0.0.1:${validPort}). Hiện đang bật chế độ Mock (${latencyMs}ms).`
          : `Kết nối OGK-Agent tại http://127.0.0.1:${validPort} thành công (${latencyMs}ms) — Trạng thái: ${status.serviceStatusLabel}.`
      );
    } catch (err) {
      setTestState('error');
      if (err instanceof OgkHttpError) {
        if (err.status === 401 || err.status === 403) {
          setTestMessage(
            `OGK-Agent từ chối X-OGK-Local-Token (HTTP ${err.status}). Vui lòng kiểm tra lại token cục bộ.`
          );
        } else if (err.status === 0) {
          setTestMessage(
            `Đã lưu cấu hình, nhưng chưa kết nối được tới http://127.0.0.1:${validPort}. Hãy đảm bảo OGK-Agent Service đang chạy trên máy.`
          );
        } else {
          setTestMessage(err.message);
        }
      } else {
        setTestMessage(
          err instanceof Error
            ? err.message
            : 'Không thể kiểm tra kết nối tới OGK-Agent.'
        );
      }
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Cấu hình OGK-Agent"
    >
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-2xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#EEF3F6] flex items-center justify-between gap-3 bg-[#F8FAFC]">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#0F766E] text-white flex items-center justify-center shrink-0">
              <Laptop className="w-4 h-4" />
            </div>
            <div>
              <h3 className="font-display font-bold text-[16.5px] text-[#102A43]">
                Cấu hình thiết bị &amp; OGK-Agent
              </h3>
              <p className="text-[12px] text-[#64748B]">
                HTTP 127.0.0.1:&lt;port&gt; · Header X-OGK-Local-Token
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[#E2E8F0]/60 text-[#64748B] cursor-pointer"
            aria-label="Đóng hộp thoại cấu hình OGK-Agent"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSaveAndTest} className="p-6 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label
                htmlFor="parent-agent-device-id"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Device ID của máy con
              </label>
              <input
                id="parent-agent-device-id"
                type="text"
                value={deviceId}
                onChange={(e) => setDeviceId(e.target.value)}
                placeholder="pc-phong-hoc"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
            </div>

            <div>
              <label
                htmlFor="parent-agent-port"
                className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
              >
                Cổng OGK-Agent (127.0.0.1)
              </label>
              <input
                id="parent-agent-port"
                type="number"
                min={1}
                max={65535}
                value={agentPort}
                onChange={(e) => setAgentPort(e.target.value)}
                placeholder="17890"
                className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="parent-agent-local-token"
              className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
            >
              Local Token (X-OGK-Local-Token)
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                id="parent-agent-local-token"
                type="password"
                value={localToken}
                onChange={(e) => setLocalToken(e.target.value)}
                placeholder="Nhập local token của OGK-Agent..."
                className="w-full rounded-xl border border-[#CBD5E1] pl-10 pr-3.5 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
              />
            </div>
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
              disabled={testState === 'testing'}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
            >
              {testState === 'testing' && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>
                {testState === 'testing'
                  ? 'Đang kiểm tra...'
                  : 'Lưu & Kiểm tra OGK-Agent'}
              </span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
