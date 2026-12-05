import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Loader2,
  Lock,
  LogIn,
  Server,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import {
  OgkClient,
  OgkHttpError,
  OgkResolvedConfig,
  OgkRuntimeConfig,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
} from '../client';

interface ParentLoginGateProps {
  client: OgkClient;
  config: Readonly<OgkResolvedConfig>;
  initialError?: string | null;
  onApplyConfig: (next: OgkRuntimeConfig) => void;
  onAuthenticated: (
    snapshot: OgkStateSnapshot | null,
    devices: ParentDeviceSummary[],
    profile?: ParentAuthProfile | null
  ) => void;
  onEnterMockMode: () => void;
}

const MIN_PASSWORD_LENGTH = 10;

export function ParentLoginGate({
  client,
  config,
  initialError,
  onApplyConfig,
  onAuthenticated,
  onEnterMockMode,
}: ParentLoginGateProps) {
  const [serverUrl, setServerUrl] = useState(config.serverUrl);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialError ?? null);

  const finalizeAuthenticatedSession = async (
    token: string,
    fallbackUsername: string,
    totpEnabled: boolean
  ) => {
    onApplyConfig({
      serverUrl: serverUrl.trim(),
      parentToken: token,
      useMock: false,
    });

    const [devices, profile] = await Promise.all([
      client.parent.listDevices(),
      client.parent.getProfile().catch(
        (): ParentAuthProfile => ({
          id: 'parent-1',
          username: fallbackUsername,
          fullName: 'Phụ huynh',
          totpEnabled,
        })
      ),
    ]);

    const requestedId = config.deviceId.trim();
    const targetDeviceId =
      requestedId && devices.some((d) => d.deviceId === requestedId)
        ? requestedId
        : devices[0]?.deviceId ?? '';

    onApplyConfig({ deviceId: targetDeviceId });

    if (!targetDeviceId) {
      onAuthenticated(null, [], profile);
      return;
    }

    const snapshot = await client.parent.getState();
    onAuthenticated(snapshot, devices, profile);
  };

  const formatAuthError = (err: unknown): string => {
    if (err instanceof OgkHttpError) {
      return err.message;
    }
    return err instanceof Error
      ? err.message
      : 'Không thể đăng nhập tới OGK-Server.';
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!serverUrl.trim()) {
      setErrorMsg('Vui lòng nhập URL HTTPS của OGK-Server.');
      return;
    }
    if (!username.trim() || !password) {
      setErrorMsg('Vui lòng nhập đầy đủ tài khoản và mật khẩu phụ huynh.');
      return;
    }
    if (password.length < MIN_PASSWORD_LENGTH) {
      setErrorMsg(
        `Mật khẩu phụ huynh phải có tối thiểu ${MIN_PASSWORD_LENGTH} ký tự.`
      );
      return;
    }

    setIsSubmitting(true);
    setErrorMsg(null);

    try {
      onApplyConfig({
        serverUrl: serverUrl.trim(),
        useMock: false,
      });

      const res = await client.parent.login({
        username: username.trim(),
        password,
      });

      if (res.requiresTotp && res.challengeToken) {
        setChallengeToken(res.challengeToken);
        setTotpCode('');
        setPassword('');
        return;
      }

      await finalizeAuthenticatedSession(
        res.token,
        res.username || username.trim(),
        res.totpEnabled
      );
      setPassword('');
    } catch (err) {
      onApplyConfig({ parentToken: '' });
      setErrorMsg(formatAuthError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleTotpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challengeToken) return;
    const cleaned = totpCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMsg('Vui lòng nhập đúng mã TOTP gồm 6 chữ số.');
      return;
    }

    setIsSubmitting(true);
    setErrorMsg(null);

    try {
      const res = await client.parent.verifyTotpLogin({
        challengeToken,
        code: cleaned,
      });
      await finalizeAuthenticatedSession(
        res.token,
        res.username || username.trim(),
        true
      );
      setChallengeToken(null);
      setTotpCode('');
    } catch (err) {
      if (err instanceof OgkHttpError && (err.status === 403 || err.status === 423)) {
        setChallengeToken(null);
      }
      onApplyConfig({ parentToken: '' });
      setErrorMsg(formatAuthError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="max-w-xl mx-auto py-4">
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-[0_10px_32px_-12px_rgba(16,42,67,0.12)] overflow-hidden">
        {/* Top Accent Header */}
        <div className="bg-gradient-to-r from-[#102A43] to-[#0F4C5C] text-white px-6 py-5 flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-white/15 border border-white/20 flex items-center justify-center shrink-0">
            {challengeToken ? (
              <Smartphone className="w-5 h-5 text-[#5EEAD4]" />
            ) : (
              <Lock className="w-5 h-5 text-[#5EEAD4]" />
            )}
          </div>
          <div>
            <h2 className="font-display text-lg font-bold tracking-tight">
              {challengeToken
                ? 'Xác thực hai yếu tố (TOTP)'
                : 'Đăng nhập App Phụ huynh'}
            </h2>
            <p className="text-[13px] text-[#CBE7EA] mt-0.5">
              {challengeToken
                ? 'Nhập mã 6 chữ số từ ứng dụng Authenticator trên điện thoại'
                : 'Xác thực mật khẩu trực tiếp qua HTTPS với OGK-Server'}
            </p>
          </div>
        </div>

        <div className="p-6 space-y-5">
          {challengeToken ? (
            <form onSubmit={handleTotpSubmit} className="space-y-4">
              <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] px-4 py-3 text-[13px] text-[#115E59]">
                Tài khoản <strong className="font-semibold">{username}</strong> đã bật bảo mật 2 lớp TOTP. Phiên thử thách có hiệu lực trong 5 phút.
              </div>

              <div>
                <label
                  htmlFor="parent-login-totp"
                  className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                >
                  Mã xác thực TOTP (6 chữ số)
                </label>
                <input
                  id="parent-login-totp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  autoFocus
                  value={totpCode}
                  onChange={(e) =>
                    setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                  }
                  placeholder="123456"
                  className="w-full rounded-xl border border-[#CBD5E1] px-4 py-3 text-center text-[22px] tracking-[0.4em] font-bold text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                />
              </div>

              {errorMsg && (
                <div
                  role="alert"
                  className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#BE123C]"
                >
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{errorMsg}</span>
                </div>
              )}

              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => {
                    setChallengeToken(null);
                    setTotpCode('');
                    setErrorMsg(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] hover:bg-[#F8FAFC] cursor-pointer"
                >
                  <ArrowLeft className="w-4 h-4" />
                  <span>Quay lại</span>
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[14px] font-semibold transition-colors cursor-pointer disabled:opacity-60 shadow-xs"
                >
                  {isSubmitting ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <ShieldCheck className="w-4 h-4" />
                  )}
                  <span>
                    {isSubmitting ? 'Đang kiểm tra mã TOTP...' : 'Xác nhận 2FA & Đăng nhập'}
                  </span>
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="login-server-url"
                  className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                >
                  URL OGK-Server (HTTPS)
                </label>
                <div className="relative">
                  <Server className="w-4 h-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="login-server-url"
                    type="text"
                    value={serverUrl}
                    onChange={(e) => setServerUrl(e.target.value)}
                    placeholder="https://127.0.0.1:8443"
                    className="w-full rounded-xl border border-[#CBD5E1] pl-10 pr-3.5 py-2.5 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label
                    htmlFor="parent-login-email"
                    className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                  >
                    Email / Tài khoản
                  </label>
                  <input
                    id="parent-login-email"
                    type="text"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="phuhuynh@ogk.local"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="parent-login-password"
                    className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                  >
                    Mật khẩu (tối thiểu 10 ký tự)
                  </label>
                  <input
                    id="parent-login-password"
                    type="password"
                    autoComplete="current-password"
                    minLength={MIN_PASSWORD_LENGTH}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
              </div>

              <div className="rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] px-3.5 py-2.5 text-[12px] text-[#475569]">
                Bảo vệ đăng nhập: mật khẩu băm Argon2id, khóa tạm 15 phút sau 5 lần nhập sai, giới hạn tần suất theo IP và hỗ trợ xác thực 2 yếu tố TOTP.
              </div>

              {errorMsg && (
                <div
                  role="alert"
                  className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2.5 flex items-start gap-2 text-[13px] font-medium text-[#BE123C]"
                >
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{errorMsg}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[14px] font-semibold transition-colors cursor-pointer disabled:opacity-60 shadow-xs"
              >
                {isSubmitting ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <LogIn className="w-4 h-4" />
                )}
                <span>
                  {isSubmitting
                    ? 'Đang xác thực với OGK-Server...'
                    : 'Đăng nhập vào App Phụ huynh'}
                </span>
              </button>
            </form>
          )}

          <div className="pt-4 border-t border-[#EEF3F6] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-[12.5px] text-[#64748B]">
              <ShieldCheck className="w-4 h-4 text-[#0F766E] shrink-0" />
              <span>Chưa có OGK-Server đang chạy?</span>
            </div>
            <button
              type="button"
              onClick={onEnterMockMode}
              className="px-3.5 py-1.5 rounded-xl bg-[#F8FAFC] hover:bg-[#F0FDFA] border border-[#CBD5E1] hover:border-[#99F6E4] text-[#0F766E] text-[12.5px] font-semibold transition-colors cursor-pointer shrink-0"
            >
              Vào chế độ Mock (xem thử)
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
