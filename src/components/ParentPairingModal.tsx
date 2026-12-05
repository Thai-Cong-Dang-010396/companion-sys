import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Laptop,
  Loader2,
  Sparkles,
  X,
} from 'lucide-react';
import {
  EnrollmentCodeResponse,
  OgkClient,
  OgkHttpError,
  ParentDeviceSummary,
} from '../client';

interface ParentPairingModalProps {
  isOpen: boolean;
  onClose: () => void;
  client: OgkClient;
  selectedChild?: { id: string; name: string; age: number } | null;
  onDevicesUpdated: (devices: ParentDeviceSummary[]) => void;
  onDevicePaired: (deviceId: string) => void;
}

export function ParentPairingModal({
  isOpen,
  onClose,
  client,
  selectedChild,
  onDevicesUpdated,
  onDevicePaired,
}: ParentPairingModalProps) {
  const [deviceName, setDeviceName] = useState('PC-Hoc-Tap');
  const [childName, setChildName] = useState(selectedChild?.name ?? 'An');
  const [childAge, setChildAge] = useState(
    selectedChild?.age ? String(selectedChild.age) : '11'
  );

  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [codeData, setCodeData] = useState<EnrollmentCodeResponse | null>(null);
  const [secondsLeft, setSecondsLeft] = useState<number>(0);
  const [copied, setCopied] = useState(false);
  const [pairedDevice, setPairedDevice] = useState<ParentDeviceSummary | null>(
    null
  );
  const [pairedDeviceIdFallback, setPairedDeviceIdFallback] = useState<
    string | null
  >(null);

  const wasOpenRef = useRef(false);

  // Reset modal state ONLY when transitioning from closed -> open (never on device list updates)
  useEffect(() => {
    if (isOpen && !wasOpenRef.current) {
      if (selectedChild) {
        setChildName(selectedChild.name);
        setChildAge(String(selectedChild.age));
      }
      setError(null);
      setCodeData(null);
      setSecondsLeft(0);
      setCopied(false);
      setPairedDevice(null);
      setPairedDeviceIdFallback(null);
    }
    wasOpenRef.current = isOpen;
  }, [isOpen, selectedChild]);

  // Countdown timer for the 10-minute code
  useEffect(() => {
    if (!isOpen || !codeData || secondsLeft <= 0) return;
    const timer = window.setInterval(() => {
      setSecondsLeft((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isOpen, codeData, secondsLeft]);

  // Poll the specific enrollment code status so it reliably detects both new & re-paired devices
  useEffect(() => {
    if (
      !isOpen ||
      !codeData ||
      pairedDevice ||
      pairedDeviceIdFallback ||
      client.isMockMode()
    ) {
      return;
    }

    const activeCode = codeData.code;
    let cancelled = false;

    const timer = window.setInterval(async () => {
      try {
        const codeStatus = await client.parent.getEnrollmentCodeStatus(
          activeCode
        );
        if (cancelled) return;

        if (codeStatus.status === 'used' && codeStatus.usedDeviceId) {
          const targetId = codeStatus.usedDeviceId;
          const latest = await client.parent.listDevices().catch(() => []);
          if (cancelled) return;
          if (latest.length > 0) {
            onDevicesUpdated(latest);
          }
          const matched =
            latest.find((d) => d.deviceId === targetId) ?? null;
          setPairedDevice(matched);
          setPairedDeviceIdFallback(targetId);
          onDevicePaired(targetId);
        } else if (codeStatus.status === 'expired') {
          setSecondsLeft(0);
          setError('Mã ghép đôi đã hết hạn. Vui lòng tạo mã mới.');
        }
      } catch {
        // ignore transient poll failures
      }
    }, 2000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    isOpen,
    codeData,
    pairedDevice,
    pairedDeviceIdFallback,
    client,
    onDevicesUpdated,
    onDevicePaired,
  ]);

  if (!isOpen) return null;

  const handleGenerateCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    setPairedDevice(null);
    setPairedDeviceIdFallback(null);

    try {
      const ageNum = Number.parseInt(childAge.trim(), 10);
      const res = await client.parent.createEnrollmentCode({
        deviceName: deviceName.trim() || 'PC-Hoc-Tap',
        childName: childName.trim() || 'An',
        childAge: Number.isInteger(ageNum) && ageNum > 0 ? ageNum : 11,
        ...(selectedChild?.id ? { childId: selectedChild.id } : {}),
      });
      setCodeData(res);
      setSecondsLeft(res.expiresInSeconds);
      setCopied(false);
    } catch (err) {
      if (err instanceof OgkHttpError) {
        setError(err.message);
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Không thể tạo mã ghép đôi 8 ký tự.'
        );
      }
    } finally {
      setGenerating(false);
    }
  };

  const handleCopyCode = async () => {
    if (!codeData) return;
    try {
      await navigator.clipboard.writeText(codeData.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // clipboard blocked
    }
  };

  const mins = Math.floor(secondsLeft / 60);
  const secs = secondsLeft % 60;
  const countdownText = `${String(mins).padStart(2, '0')}:${String(
    secs
  ).padStart(2, '0')}`;
  const isPairedSuccess = Boolean(pairedDevice || pairedDeviceIdFallback);

  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-[2px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Ghép đôi máy của trẻ"
    >
      <div className="bg-white rounded-2xl border border-[#DFEAEE] shadow-2xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#EEF3F6] flex items-center justify-between gap-3 bg-[#F8FAFC]">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#0F766E] text-white flex items-center justify-center shrink-0">
              <Laptop className="w-4 h-4" />
            </div>
            <div>
              <h3 className="font-display font-bold text-[16.5px] text-[#102A43]">
                Ghép đôi máy của trẻ (Mã 8 ký tự)
              </h3>
              <p className="text-[12px] text-[#64748B]">
                Kết nối thật OGK-Agent trên máy con với OGK-Server
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[#E2E8F0]/60 text-[#64748B] cursor-pointer"
            aria-label="Đóng hộp thoại ghép đôi"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-4">
          <form onSubmit={handleGenerateCode} className="space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-1">
                <label
                  htmlFor="pair-child-name"
                  className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                >
                  Tên của bé
                </label>
                <input
                  id="pair-child-name"
                  type="text"
                  value={childName}
                  onChange={(e) => setChildName(e.target.value)}
                  className="w-full rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                />
              </div>
              <div className="sm:col-span-1">
                <label
                  htmlFor="pair-child-age"
                  className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                >
                  Tuổi
                </label>
                <input
                  id="pair-child-age"
                  type="number"
                  min={4}
                  max={18}
                  value={childAge}
                  onChange={(e) => setChildAge(e.target.value)}
                  className="w-full rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13.5px] text-[#102A43] font-mono-num focus:outline-none focus:border-[#0F766E]"
                />
              </div>
              <div className="sm:col-span-1">
                <label
                  htmlFor="pair-device-name"
                  className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                >
                  Tên máy
                </label>
                <input
                  id="pair-device-name"
                  type="text"
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  className="w-full rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={generating}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
            >
              {generating ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Sparkles className="w-4 h-4" />
              )}
              <span>
                {generating
                  ? 'Đang tạo mã ghép đôi...'
                  : codeData
                  ? 'Tạo mã 8 ký tự mới'
                  : 'Tạo mã ghép đôi 8 ký tự'}
              </span>
            </button>
          </form>

          {error && (
            <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3 flex items-start gap-2.5 text-[13px] font-medium text-[#BE123C]">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {codeData && !isPairedSuccess && (
            <div className="rounded-2xl border border-[#99F6E4] bg-gradient-to-br from-[#F0FDFA] to-[#FFFFFF] p-5 text-center space-y-3">
              <div className="text-[12px] font-bold uppercase tracking-wide text-[#0F766E]">
                Mã ghép đôi (hiệu lực còn {countdownText})
              </div>
              <div className="flex items-center justify-center gap-3">
                <span className="font-mono-num font-extrabold text-3xl tracking-[0.22em] text-[#102A43] bg-white border border-[#CCFBF1] rounded-xl px-5 py-2.5 shadow-2xs select-all">
                  {codeData.code}
                </span>
                <button
                  type="button"
                  onClick={handleCopyCode}
                  className="inline-flex items-center gap-1.5 px-3 py-2.5 rounded-xl bg-white hover:bg-[#F0FDFA] border border-[#CBD5E1] text-[13px] font-semibold text-[#102A43] cursor-pointer"
                >
                  {copied ? (
                    <>
                      <Check className="w-4 h-4 text-[#059669]" />
                      <span>Đã chép</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-4 h-4 text-[#64748B]" />
                      <span>Chép mã</span>
                    </>
                  )}
                </button>
              </div>
              <p className="text-[13px] text-[#475569] leading-relaxed">
                Trên giao diện <strong>Máy của Trẻ (Agent)</strong>, bấm{' '}
                <strong>“Ghép đôi mã 8 ký tự”</strong> và nhập mã{' '}
                <strong className="font-mono-num text-[#102A43]">
                  {codeData.code}
                </strong>
                . App Phụ huynh đang tự chờ máy con kết nối...
              </p>
            </div>
          )}

          {isPairedSuccess && (
            <div className="rounded-2xl bg-[#ECFDF5] border border-[#A7F3D0] p-4 flex items-start gap-3 text-[#065F46]">
              <CheckCircle2 className="w-5 h-5 shrink-0 mt-0.5 text-[#059669]" />
              <div className="space-y-1 text-[13.5px]">
                <div className="font-display font-bold">
                  Ghép đôi thành công với máy “
                  {pairedDevice?.deviceName ?? deviceName}”!
                </div>
                <p className="text-[12.5px]">
                  Device ID:{' '}
                  <strong className="font-mono-num">
                    {pairedDevice?.deviceId ?? pairedDeviceIdFallback}
                  </strong>{' '}
                  — App Phụ huynh đã tự chuyển sang quản lý thiết bị này.
                </p>
              </div>
            </div>
          )}

          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-xl border border-[#CBD5E1] text-[13.5px] font-semibold text-[#475569] hover:bg-[#F8FAFC] cursor-pointer"
            >
              Đóng
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
