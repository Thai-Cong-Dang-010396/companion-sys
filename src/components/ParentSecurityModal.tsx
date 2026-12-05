import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import {
  OgkClient,
  OgkHttpError,
  ParentAuthProfile,
  TotpSetupBundle,
} from '../client';

interface ParentSecurityModalProps {
  isOpen: boolean;
  onClose: () => void;
  client: OgkClient;
  profile: ParentAuthProfile | null;
  isMockMode: boolean;
  onProfileUpdated: (next: ParentAuthProfile) => void;
}

const MIN_PASSWORD_LENGTH = 10;

export function ParentSecurityModal({
  isOpen,
  onClose,
  client,
  profile,
  isMockMode,
  onProfileUpdated,
}: ParentSecurityModalProps) {
  const [activeTab, setActiveTab] = useState<'totp' | 'password'>('totp');

  // TOTP state
  const [setupBundle, setSetupBundle] = useState<TotpSetupBundle | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [totpEnableCode, setTotpEnableCode] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Disable TOTP state
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');

  // Change password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setSetupBundle(null);
    setQrDataUrl('');
    setTotpEnableCode('');
    setDisablePassword('');
    setDisableCode('');
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
  }, [isOpen]);

  useEffect(() => {
    let cancelled = false;
    if (!setupBundle?.otpauthUri) {
      setQrDataUrl('');
      return;
    }
    QRCode.toDataURL(setupBundle.otpauthUri, {
      width: 200,
      margin: 1,
      color: { dark: '#102A43', light: '#FFFFFF' },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl('');
      });
    return () => {
      cancelled = true;
    };
  }, [setupBundle]);

  if (!isOpen) return null;

  const totpEnabled = Boolean(profile?.totpEnabled);

  const extractErr = (err: unknown, fallback: string) =>
    err instanceof OgkHttpError
      ? err.message
      : err instanceof Error
      ? err.message
      : fallback;

  const handleStartSetupTotp = async () => {
    setIsSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const bundle = await client.parent.setupTotp();
      setSetupBundle(bundle);
      setTotpEnableCode('');
    } catch (err) {
      setErrorMsg(extractErr(err, 'Không thể khởi tạo mã TOTP.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleEnableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = totpEnableCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMsg('Vui lòng nhập đúng mã xác thực 6 chữ số.');
      return;
    }
    setIsSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const updated = await client.parent.enableTotp(cleaned);
      onProfileUpdated(updated);
      setSetupBundle(null);
      setQrDataUrl('');
      setTotpEnableCode('');
      setSuccessMsg('Đã bật xác thực hai yếu tố TOTP thành công!');
    } catch (err) {
      setErrorMsg(extractErr(err, 'Không thể kích hoạt TOTP.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDisableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!disablePassword) {
      setErrorMsg('Vui lòng nhập mật khẩu hiện tại để tắt TOTP 2FA.');
      return;
    }
    const cleaned = disableCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      setErrorMsg('Vui lòng nhập mã TOTP 6 chữ số hiện tại để xác nhận tắt 2FA.');
      return;
    }
    setIsSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const updated = await client.parent.disableTotp({
        password: disablePassword,
        code: cleaned,
      });
      onProfileUpdated(updated);
      setDisablePassword('');
      setDisableCode('');
      setSuccessMsg('Đã tắt xác thực hai yếu tố TOTP.');
    } catch (err) {
      setErrorMsg(extractErr(err, 'Không thể tắt TOTP 2FA.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || !newPassword) {
      setErrorMsg('Vui lòng nhập đầy đủ mật khẩu hiện tại và mật khẩu mới.');
      return;
    }
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setErrorMsg(
        `Mật khẩu mới phải có tối thiểu ${MIN_PASSWORD_LENGTH} ký tự.`
      );
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Xác nhận mật khẩu mới không khớp.');
      return;
    }

    setIsSubmitting(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await client.parent.changePassword({
        currentPassword,
        newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccessMsg('Đã đổi mật khẩu phụ huynh thành công (băm Argon2id).');
    } catch (err) {
      setErrorMsg(extractErr(err, 'Không thể đổi mật khẩu phụ huynh.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleCopySecret = async () => {
    if (!setupBundle?.secret) return;
    try {
      await navigator.clipboard.writeText(setupBundle.secret);
      setCopiedSecret(true);
      window.setTimeout(() => setCopiedSecret(false), 2000);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Bảo mật tài khoản Phụ huynh & TOTP 2FA"
    >
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-2xl w-full max-w-xl overflow-hidden max-h-[92vh] flex flex-col">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#EEF3F6] flex items-center justify-between gap-3 bg-[#F8FAFC]">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#0F766E] text-white flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div>
              <h3 className="font-display font-bold text-[16.5px] text-[#102A43]">
                Bảo mật tài khoản Phụ huynh
              </h3>
              <p className="text-[12px] text-[#64748B]">
                {profile?.username || 'Phụ huynh'} ·{' '}
                {totpEnabled ? 'Đã bật TOTP 2FA' : 'Chưa bật TOTP 2FA'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[#E2E8F0]/60 text-[#64748B] cursor-pointer"
            aria-label="Đóng hộp thoại bảo mật"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 overflow-y-auto">
          {isMockMode && (
            <div className="rounded-xl bg-[#FFFBEB] border border-[#FCD34D] px-3.5 py-2.5 text-[12.5px] text-[#92400E]">
              Đang chạy chế độ Mock — các thao tác 2FA/đổi mật khẩu chỉ mô phỏng cục bộ.
            </div>
          )}

          {/* Switcher */}
          <div className="flex p-1 rounded-xl bg-[#F1F5F9] border border-[#E2E8F0]">
            <button
              type="button"
              onClick={() => {
                setActiveTab('totp');
                setErrorMsg(null);
                setSuccessMsg(null);
              }}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-[13px] font-semibold transition-colors cursor-pointer ${
                activeTab === 'totp'
                  ? 'bg-white text-[#102A43] shadow-2xs'
                  : 'text-[#64748B] hover:text-[#102A43]'
              }`}
            >
              <Smartphone className="w-3.5 h-3.5" />
              <span>Xác thực 2 yếu tố (TOTP)</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('password');
                setErrorMsg(null);
                setSuccessMsg(null);
              }}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-lg text-[13px] font-semibold transition-colors cursor-pointer ${
                activeTab === 'password'
                  ? 'bg-white text-[#102A43] shadow-2xs'
                  : 'text-[#64748B] hover:text-[#102A43]'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Đổi mật khẩu</span>
            </button>
          </div>

          {activeTab === 'totp' ? (
            <div className="space-y-4">
              <div
                className={`rounded-xl border px-4 py-3.5 flex items-center justify-between gap-3 ${
                  totpEnabled
                    ? 'bg-[#ECFDF5] border-[#A7F3D0]'
                    : 'bg-[#F8FAFC] border-[#E2E8F0]'
                }`}
              >
                <div className="flex items-center gap-3">
                  {totpEnabled ? (
                    <ShieldCheck className="w-5 h-5 text-[#059669] shrink-0" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-[#D97706] shrink-0" />
                  )}
                  <div>
                    <div className="font-semibold text-[13.5px] text-[#102A43]">
                      {totpEnabled
                        ? 'TOTP 2FA đang được kích hoạt'
                        : 'TOTP 2FA chưa được kích hoạt'}
                    </div>
                    <div className="text-[12px] text-[#64748B]">
                      Dùng Google Authenticator, Microsoft Authenticator hoặc Authy để bảo vệ tài khoản Phụ huynh.
                    </div>
                  </div>
                </div>
              </div>

              {!totpEnabled ? (
                !setupBundle ? (
                  <button
                    type="button"
                    disabled={isSubmitting}
                    onClick={handleStartSetupTotp}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                  >
                    {isSubmitting ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Smartphone className="w-4 h-4" />
                    )}
                    <span>Tạo mã QR thiết lập TOTP 2FA</span>
                  </button>
                ) : (
                  <form onSubmit={handleEnableTotp} className="space-y-4">
                    <div className="rounded-xl border border-[#CCFBF1] bg-[#F0FDFA] p-4 flex flex-col sm:flex-row items-center gap-4">
                      {qrDataUrl && (
                        <img
                          src={qrDataUrl}
                          alt="Mã QR thiết lập TOTP 2FA"
                          className="w-40 h-40 rounded-xl border border-[#99F6E4] bg-white p-1.5 shrink-0"
                        />
                      )}
                      <div className="space-y-2 min-w-0 flex-1">
                        <div className="text-[13px] font-semibold text-[#102A43]">
                          Quét mã QR bằng ứng dụng Authenticator
                        </div>
                        <p className="text-[12px] text-[#475569]">
                          Hoặc nhập thủ công khóa bí mật Base32 bên dưới rồi điền mã 6 số để kích hoạt:
                        </p>
                        <div className="flex items-center gap-2">
                          <code className="px-2.5 py-1.5 rounded-lg bg-white border border-[#CBD5E1] text-[12px] font-mono-num text-[#102A43] break-all">
                            {setupBundle.secret}
                          </code>
                          <button
                            type="button"
                            onClick={handleCopySecret}
                            className="p-2 rounded-lg border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[#475569] cursor-pointer shrink-0"
                            aria-label="Sao chép khóa bí mật TOTP"
                          >
                            {copiedSecret ? (
                              <Check className="w-3.5 h-3.5 text-[#059669]" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="totp-enable-code"
                        className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                      >
                        Nhập mã 6 chữ số từ ứng dụng để kích hoạt
                      </label>
                      <input
                        id="totp-enable-code"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={totpEnableCode}
                        onChange={(e) =>
                          setTotpEnableCode(
                            e.target.value.replace(/\D/g, '').slice(0, 6)
                          )
                        }
                        placeholder="123456"
                        className="w-full rounded-xl border border-[#CBD5E1] px-4 py-2.5 text-center text-[20px] tracking-[0.35em] font-bold text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={isSubmitting}
                      className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                    >
                      {isSubmitting && (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      )}
                      <span>Xác nhận &amp; Bật TOTP 2FA</span>
                    </button>
                  </form>
                )
              ) : (
                <form onSubmit={handleDisableTotp} className="space-y-3.5">
                  <div className="text-[13px] font-semibold text-[#102A43]">
                    Tắt xác thực hai yếu tố TOTP
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label
                        htmlFor="totp-disable-pass"
                        className="block text-[12.5px] font-semibold text-[#475569] mb-1"
                      >
                        Mật khẩu hiện tại
                      </label>
                      <input
                        id="totp-disable-pass"
                        type="password"
                        value={disablePassword}
                        onChange={(e) => setDisablePassword(e.target.value)}
                        placeholder="••••••••••"
                        className="w-full rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="totp-disable-code"
                        className="block text-[12.5px] font-semibold text-[#475569] mb-1"
                      >
                        Mã TOTP 6 số hiện tại
                      </label>
                      <input
                        id="totp-disable-code"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        value={disableCode}
                        onChange={(e) =>
                          setDisableCode(
                            e.target.value.replace(/\D/g, '').slice(0, 6)
                          )
                        }
                        placeholder="123456"
                        className="w-full rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                      />
                    </div>
                  </div>
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#FFF1F2] hover:bg-[#FFE4E6] border border-[#FECDD3] text-[#BE123C] text-[13px] font-semibold cursor-pointer disabled:opacity-60"
                  >
                    {isSubmitting && (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    )}
                    <span>Tắt TOTP 2FA</span>
                  </button>
                </form>
              )}
            </div>
          ) : (
            <form onSubmit={handleChangePassword} className="space-y-3.5">
              <div>
                <label
                  htmlFor="parent-current-pass"
                  className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                >
                  Mật khẩu hiện tại
                </label>
                <input
                  id="parent-current-pass"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="••••••••••"
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                />
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label
                    htmlFor="parent-new-pass"
                    className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                  >
                    Mật khẩu mới (tối thiểu 10 ký tự)
                  </label>
                  <input
                    id="parent-new-pass"
                    type="password"
                    autoComplete="new-password"
                    minLength={MIN_PASSWORD_LENGTH}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="••••••••••"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="parent-confirm-pass"
                    className="block text-[13px] font-semibold text-[#102A43] mb-1.5"
                  >
                    Xác nhận mật khẩu mới
                  </label>
                  <input
                    id="parent-confirm-pass"
                    type="password"
                    autoComplete="new-password"
                    minLength={MIN_PASSWORD_LENGTH}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="••••••••••"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
              >
                {isSubmitting ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <KeyRound className="w-4 h-4" />
                )}
                <span>Lưu mật khẩu mới</span>
              </button>
            </form>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3 flex items-start gap-2.5 text-[13px] font-medium text-[#BE123C]"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {successMsg && (
            <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-3 flex items-start gap-2.5 text-[13px] font-medium text-[#065F46]">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
